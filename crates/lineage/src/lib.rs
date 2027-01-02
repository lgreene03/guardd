//! The process tree, keyed by process image, with each process tagged by the
//! agent session it belongs to, or none.
//!
//! A process inherits its tag across exec and from its parent, and a session
//! starts when an untagged process execs an image that matches a root rule.
//! The processes already running when tracking starts are added from the
//! process table by [`Tracker::seed`], by the same rules. A process image is
//! keyed by its [`ProcessKey`], which every platform has; tokens and keys are
//! plain values, so recorded decision logs replay in tests on any machine.
//!
//! In a session an agent that is a script started, or one known by its
//! program's name or place alone ([`known_by_program`]), the tracker also
//! knows which processes are the agent's own ([`Tracker::is_own`]), since
//! neither has a code identity to name it by.

use std::collections::{HashMap, HashSet};
use std::mem;

use model::{AgentKind, AgentTag, ClaimedPackage, Outer, ProcessKey, ProcessToken};

pub mod win;

/// How a root rule recognises an agent's executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matcher {
    /// The whole executable path. A `*` in it also stands for any one name
    /// ([`path_matches`]), for an agent whose own installer puts its binary
    /// in a folder named by its version, as Claude Code's does on Linux
    /// (`~/.local/share/claude/versions/VERSION`); a pattern that starts
    /// `/**/` names the end of the path, in whatever folder it lies. A pattern
    /// also takes `PATH (deleted)`, as [`Matcher::FileName`] does. A false
    /// match only puts a program under the boundary.
    Path(String),
    /// The last path component only, or what it starts with where the rule
    /// ends in `*`; and as Linux names a program an update has replaced
    /// since it started, `NAME (deleted)`.
    FileName(String),
    /// The code-signing identifier Endpoint Security reports, alone. Any
    /// ad-hoc signature can choose its identifier, so this can be copied.
    SigningId(String),
    /// The signing identifier and the team ID together. Only the holder of
    /// that team's certificate can produce both. Codex signs its binary with
    /// the bare identifier `codex`, so the team ID carries the weight.
    Signed { team_id: String, signing_id: String },
    /// A script a package manager runs while installing packages: an exec
    /// whose environment carries `npm_lifecycle_event` naming one of
    /// [`NPM_INSTALL_EVENTS`]. npm execs each lifecycle script as `sh` with
    /// that variable set, so the script's own image is the session's root;
    /// pnpm, Yarn and Bun set it too. Deno sets none, and its lifecycle
    /// scripts are known instead by [`DENO_LIFECYCLE_VARIABLE`]. Setting
    /// either variable by hand only puts a process under the boundary, so a
    /// forged one gains nothing.
    NpmInstallScript,
    /// A Cargo build script: an exec of a program whose name starts with
    /// `build-script-`, as Cargo names the program it builds from a
    /// package's `build.rs`, or with `build_script_`, as Cargo 1.100.0
    /// names it in its newer build folder layout,
    /// `build/PACKAGE/HASH/out/build_script_build` (seen in a Linux VM and on
    /// GitHub's hosted runners; on macOS from the same Cargo, unverified). A
    /// forged name only puts a program under the boundary. A procedural macro
    /// runs inside rustc and is not seen.
    CargoBuildScript,
    /// A Python package's own build code, run by pip, uv, PDM or Poetry: an
    /// exec whose environment holds one of [`PYTHON_BUILD_VARIABLES`], which
    /// they set for the processes running a package's `setup.py` or PEP 517
    /// hooks and not for themselves.
    PythonBuild,
    /// A Ruby gem's own build code, run by `gem` or Bundler: an exec whose
    /// script ([`Exec::script`]) is one of the files RubyGems builds a gem
    /// with ([`gem_build`]), in an installed gem's own folder
    /// ([`model::name::gem_folder`]). RubyGems runs each step as a program of
    /// its own in the extension's folder, and sets no variable that names it
    /// (`lib/rubygems/ext/builder.rb`, 3.0.3 and the current source); Bundler
    /// builds through the same class. The same file in the developer's own
    /// project is no gem's. A `configure` script is not known, but the `make`
    /// after it is; a Cargo gem's build scripts are Cargo's.
    RubyBuild,
    /// A coding agent that is a script, so its interpreter's identity names
    /// no agent: an exec whose script, as it was given ([`Exec::script`]) or
    /// with its links resolved ([`Exec::real_script`]), ends as this
    /// pattern does, compared folder by folder, where `*` stands for any one
    /// folder or file name. The pattern names the agent's own package
    /// layout, not the folder npm or Homebrew put it in, nor its version.
    /// A false match only puts a program under the boundary.
    Script(String),
    /// One of Apple's own programs, by its signing identifier on a
    /// platform binary ([`Exec::platform`]), which only Apple can sign. A
    /// handler's own code is named so ([`Handler`]); no root rule uses it.
    Platform(String),
    /// A packaged program on Linux, by its path and the file that path
    /// named when it was last read, by device and inode ([`FileId`]): only
    /// an exec of that very file at that path matches ([`Exec::file`]), so
    /// another file at the path, as one bound over it in another mount
    /// namespace, does not, nor the file put there by an upgrade until the
    /// platform has read the path again and checked it ([`Tracker::refile`]).
    /// None where no file at the path has passed its check: then no exec
    /// matches. A process is still marked by the path alone, a replaced
    /// file's ` (deleted)` included ([`Matcher::marks_by_path`]), since a
    /// mark only makes what it starts stricter. A content handler's images are
    /// named so on Linux; no root rule uses it.
    Packaged { path: String, file: Option<FileId> },
}

/// Whether a root rule by path or file name makes the agent `kind`'s program
/// its session's own ([`Tracker::is_own`]): Kiro CLI and Cline, native
/// programs whose makers publish no signing identity to know them by.
fn known_by_program(kind: AgentKind) -> bool {
    matches!(kind, AgentKind::KiroCli | AgentKind::Cline)
}

/// Interpreters whose arguments name the script they run
/// ([`script_argument`]): Node.js, Bun, Deno and Python; and Ruby, `make` and
/// CMake, for a gem's build alone.
pub fn is_interpreter(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(name, "node" | "bun" | "deno" | "python" | "python3" | "cmake")
        || name.strip_prefix("python3.").is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        || is_ruby(name)
        || is_make(name)
}

/// Ruby by its program's name: `ruby`, with its version as Debian names it
/// (`ruby3.2`), Fedora's `ruby-mri` (unverified) or TruffleRuby.
fn is_ruby(name: &str) -> bool {
    matches!(name, "ruby-mri" | "truffleruby") || name.strip_prefix("ruby").is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn is_make(name: &str) -> bool {
    matches!(name, "make" | "gmake" | "gnumake")
}

/// Whether `file` is one RubyGems runs with Ruby to configure a gem's build,
/// by the name its own `builder_for` looks for.
fn configures_gem(file: &str) -> bool {
    file.contains("extconf") || file.to_ascii_lowercase().contains("mkrf_conf")
}

/// Whether `script` is a file RubyGems builds an installed gem with.
fn gem_build(script: &str) -> bool {
    script.rsplit_once('/').is_some_and(|(folder, file)| {
        (matches!(file, "Makefile" | "Rakefile" | "CMakeLists.txt") || configures_gem(file)) && model::name::gem_folder(folder).is_some()
    })
}

/// Node.js's options that take a value, which is the next argument unless
/// it follows `=`: every option `node --help` shows with `=...` (Node.js
/// 26.10.0, whose list holds those of 24.12.0 and 24.21.0), less the ones in
/// [`NODE_PROGRAM_OPTIONS`] and `--experimental-default-config-file`, which
/// the help shows beside `--experimental-config-file=...` but which takes
/// no value. An option whose value is optional (`--inspect[=...]`) takes
/// one only after `=`, and V8's own options need `=` for a value too: node
/// refuses `--stack-size 4000`.
const NODE_VALUE_OPTIONS: &[&str] = &[
    "--allow-fs-read",
    "--allow-fs-write",
    "--bench-isolation",
    "--bench-name-pattern",
    "--bench-reporter",
    "--bench-reporter-destination",
    "--bench-samples",
    "--bench-warmup",
    "--build-sea",
    "--build-snapshot-config",
    "-C",
    "--conditions",
    "--cpu-prof-dir",
    "--cpu-prof-interval",
    "--cpu-prof-name",
    "--diagnostic-dir",
    "--disable-proto",
    "--disable-warning",
    "--dns-result-order",
    "--env-file",
    "--env-file-if-exists",
    "--experimental-config-file",
    "--loader",
    "--experimental-loader",
    "--experimental-package-map",
    "--experimental-sea-config",
    "--experimental-test-tag-filter",
    "--heap-prof-dir",
    "--heap-prof-interval",
    "--heap-prof-name",
    "--heapsnapshot-near-heap-limit",
    "--heapsnapshot-signal",
    "--icu-data-dir",
    "--import",
    "--input-type",
    "--debug-port",
    "--inspect-port",
    "--inspect-publish-uid",
    "--localstorage-file",
    "--max-http-header-size",
    "--max-old-space-size-percentage",
    "--network-family-autoselection-attempt-timeout",
    "--openssl-config",
    "--redirect-warnings",
    "--report-directory",
    "--report-dir",
    "--report-filename",
    "--report-signal",
    "-r",
    "--require",
    "--secure-heap",
    "--secure-heap-min",
    "--snapshot-blob",
    "--test-concurrency",
    "--test-coverage-branches",
    "--test-coverage-exclude",
    "--test-coverage-functions",
    "--test-coverage-include",
    "--test-coverage-lines",
    "--test-global-setup",
    "--experimental-test-isolation",
    "--test-isolation",
    "--test-name-pattern",
    "--test-random-seed",
    "--test-reporter",
    "--test-reporter-destination",
    "--test-rerun-failures",
    "--test-shard",
    "--test-skip-pattern",
    "--test-timeout",
    "--title",
    "--tls-cipher-list",
    "--tls-keylog",
    "--trace-event-categories",
    "--trace-event-file-pattern",
    "--trace-require-module",
    "--unhandled-rejections",
    "--use-largepages",
    "--v8-pool-size",
    "--vfs-load",
    "--vfs-mount",
    "--watch-kill-signal",
    "--watch-path",
];

/// Node.js's options whose value is the program, so that no script file
/// runs (`node --help`): code to evaluate or print, and a `package.json`
/// script by name. `-pe` is Node.js's own alias for `--print --eval`.
const NODE_PROGRAM_OPTIONS: &[&str] = &["-e", "--eval", "-p", "--print", "-pe", "--run"];

/// Python's options that take a value, attached or as the next argument
/// (`python3 --help`, Python 3.14.5). Short options may be clustered, as
/// in `-IW ignore`.
const PYTHON_VALUE_OPTIONS: &[u8] = b"WX";

/// Python's options that end the options with the program (`python3
/// --help`): `-c` a command and `-m` a module, so no script file is named.
const PYTHON_PROGRAM_OPTIONS: &[u8] = b"cm";

/// Python's long options that take the next argument as their value
/// (`python3 --help`). Python does not accept `=` with them.
const PYTHON_LONG_VALUE_OPTIONS: &[&str] = &["--check-hash-based-pycs"];

/// What an interpreter's option does to the arguments after it.
enum Takes {
    Nothing,
    /// The next argument, as its value.
    Value,
    /// The program, so that no script file runs.
    Program,
}

/// What `option` takes, given to the interpreter named `interpreter`.
/// Bun's and Deno's options are not known, so theirs take nothing.
fn takes(interpreter: &str, option: &str) -> Takes {
    if interpreter == "node" {
        let (name, attached) = option.split_once('=').map_or((option, false), |(n, _)| (n, true));
        // Node.js reads `_` in a long option's name as `-`.
        let name = match name.strip_prefix("--") {
            Some(long) => format!("--{}", long.replace('_', "-")),
            None => name.to_owned(),
        };
        if NODE_PROGRAM_OPTIONS.contains(&name.as_str()) {
            return Takes::Program;
        }
        if !attached && NODE_VALUE_OPTIONS.contains(&name.as_str()) {
            return Takes::Value;
        }
        return Takes::Nothing;
    }
    if is_ruby(interpreter) {
        // `ruby --help`: a value attached to one of these is read as part of
        // the option.
        return match option {
            "-I" | "-r" | "-C" | "-E" | "--encoding" | "--external-encoding" | "--internal-encoding" => Takes::Value,
            _ if option.starts_with("-e") => Takes::Program,
            _ => Takes::Nothing,
        };
    }
    if !interpreter.starts_with("python") {
        return Takes::Nothing;
    }
    if option.starts_with("--") {
        return if PYTHON_LONG_VALUE_OPTIONS.contains(&option) { Takes::Value } else { Takes::Nothing };
    }
    for (i, c) in option.bytes().enumerate().skip(1) {
        if PYTHON_PROGRAM_OPTIONS.contains(&c) {
            return Takes::Program;
        }
        if PYTHON_VALUE_OPTIONS.contains(&c) {
            // The rest of the cluster is the value, if there is a rest.
            return if i + 1 == option.len() { Takes::Value } else { Takes::Nothing };
        }
    }
    Takes::Nothing
}

/// Whether `word`, as the first argument to `interpreter` that is not an
/// option, is a subcommand that a script file follows: Bun's `run`, and
/// Deno's `run`, `test` and `task`. Bun also runs a `package.json` script
/// by name after `run`, and Deno's `task` takes a task's name, so what
/// follows may name no file, and then matches no root rule. Unverified:
/// from Bun's and Deno's documentation (`bun run <file or script>`, `deno
/// run [OPTIONS] [SCRIPT_ARG]`), since neither program is installed on the
/// development host to read its `--help`.
fn subcommand(interpreter: &str, word: &str) -> bool {
    match interpreter {
        "bun" => word == "run",
        "deno" => matches!(word, "run" | "test" | "task"),
        _ => false,
    }
}

/// The script an interpreter runs, from its arguments, argv[0] first: the
/// first that is neither an option nor an option's value, or the one after
/// `--`; for Bun and Deno, the first after a leading subcommand that a
/// script file follows ([`subcommand`]). None for any other program, and
/// where no script file runs: code given with `-e`, `-p` or `-c`, a module
/// named with `-m`, a `package.json` script named with `--run`, or standard
/// input (`-`).
///
/// Of Ruby, `make` and CMake only what may be a gem's build is given, so
/// nothing else they run is read as a script: a file that configures one, the
/// `Rakefile` of a `rake` given `RUBYARCHDIR=`, the `Makefile` of a `make`
/// given `DESTDIR=`, and the `CMakeLists.txt` of a `cmake` given
/// `-DCMAKE_INSTALL_PREFIX=`, as RubyGems runs each, the last three in the
/// working directory.
pub fn script_argument<'a>(path: &str, args: &'a [String]) -> Option<&'a str> {
    if !is_interpreter(path) {
        return None;
    }
    let interpreter = path.rsplit('/').next().unwrap_or(path);
    let given = |variable: &str| args.iter().any(|a| a.starts_with(variable));
    if interpreter == "cmake" {
        return given("-DCMAKE_INSTALL_PREFIX=").then_some("CMakeLists.txt");
    }
    if is_make(interpreter) {
        return given("DESTDIR=").then_some("Makefile");
    }
    let script = first_script(interpreter, args)?;
    if !is_ruby(interpreter) {
        return Some(script);
    }
    let file = script.rsplit('/').next().unwrap_or(script);
    if file.starts_with("rake") && given("RUBYARCHDIR=") {
        return Some("Rakefile");
    }
    configures_gem(file).then_some(script)
}

/// The first of `args` that names a script file to `interpreter`.
fn first_script<'a>(interpreter: &str, args: &'a [String]) -> Option<&'a str> {
    let mut rest = args.iter().skip(1).map(String::as_str);
    let mut leading = true;
    while let Some(a) = rest.next() {
        match a {
            "--" => return rest.next(),
            "-" => return None,
            _ if !a.starts_with('-') && leading && subcommand(interpreter, a) => leading = false,
            _ if !a.starts_with('-') => return Some(a),
            _ => match takes(interpreter, a) {
                Takes::Nothing => {}
                Takes::Value => {
                    rest.next();
                }
                Takes::Program => return None,
            },
        }
    }
    None
}

/// An interpreter's script argument as a path from `/`: a relative one is
/// joined to the process's working directory, the folder it names a file
/// from. `.` and `..` are resolved by name and no link is followed, so this
/// reads no disk. None for a relative argument whose working directory is
/// not known.
pub fn script_path(arg: &str, cwd: Option<&str>) -> Option<String> {
    let joined = match cwd {
        _ if arg.starts_with('/') => arg.to_owned(),
        Some(cwd) if cwd.starts_with('/') => format!("{cwd}/{arg}"),
        _ => return None,
    };
    Some(format!("/{}", parts(&joined).join("/")))
}

/// An interpreter's script argument as its real path, every link resolved:
/// None for a relative path, which names a file only from the process's
/// own folder, and for one that does not resolve. This reads the disk, so
/// `guardd` calls it only where an exec's own-ness turns on it
/// ([`Exec::real_script`]).
pub fn real_path(arg: &str) -> Option<String> {
    if !arg.starts_with('/') {
        return None;
    }
    std::fs::canonicalize(arg).ok()?.into_os_string().into_string().ok()
}

/// A path's names, with `.` and `..` resolved by name.
fn parts(s: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for c in s.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// Whether `path` is `pattern`, a whole path with a `*` in it, name by name,
/// where `*` stands for any one name, and a leading `**` for any folders.
/// Each other name is compared exactly, as [`Matcher::Path`] compares a
/// path, since an executable's path is read as it is. A pattern with no `*`
/// matches nothing here.
pub fn path_matches(path: &str, pattern: &str) -> bool {
    if !pattern.contains('*') || !path.starts_with('/') || !pattern.starts_with('/') {
        return false;
    }
    let (mut p, mut q): (Vec<&str>, Vec<&str>) = (path.split('/').collect(), pattern.split('/').collect());
    if q.get(1) == Some(&"**") {
        q.drain(..2);
        if q.is_empty() || p.len() <= q.len() {
            return false;
        }
        p.drain(..p.len() - q.len());
    }
    p.len() == q.len() && p.iter().zip(&q).all(|(a, b)| (*b == "*" && !a.is_empty()) || a == b)
}

/// Whether `path` ends as `pattern` does, folder by folder, with `.` and
/// `..` resolved and case folded as the default APFS volume does; `*` in
/// the pattern stands for any one name.
pub fn script_matches(path: &str, pattern: &str) -> bool {
    let (p, q) = (parts(path), parts(pattern));
    path.starts_with('/')
        && !q.is_empty()
        && q.len() <= p.len()
        && p[p.len() - q.len()..].iter().zip(&q).all(|(a, b)| *b == "*" || model::name::fold(a) == model::name::fold(b))
}

/// The variables that mark a Python package build's processes, by the tool
/// that sets them. Each marks a build of the developer's own project too, as
/// pip's always have.
///
/// - pip: `PIP_REQ_TRACKER`, set for both a `setup.py` build and a PEP 517
///   one (seen with pip 21.2.4), and `PIP_BUILD_TRACKER`, what later pip
///   releases call it (from pip's source, not yet seen running).
/// - The PEP 517 hooks library, which pip, PDM and Poetry build through:
///   `PEP517_BUILD_BACKEND` in its releases as `pep517`, and
///   `_PYPROJECT_HOOKS_BUILD_BACKEND` since it became `pyproject_hooks`, set
///   for the process that runs a backend's hooks (pip 25.3's own copy,
///   `pip/_vendor/pyproject_hooks/_impl.py`, which sets no other). PDM's and
///   Poetry's use of it is from their source, not seen running.
/// - uv, whose build frontend is its own: `UV_INTERNAL__BUILD_DIR`, set for
///   the Python process that runs a backend's hooks, from uv 0.11.22
///   (`crates/uv-build-frontend/src/lib.rs` and
///   `crates/uv-static/src/env_vars.rs` in uv's source, not yet seen
///   running). An earlier uv sets none of these.
pub const PYTHON_BUILD_VARIABLES: [&str; 5] = [
    "PIP_REQ_TRACKER",
    "PIP_BUILD_TRACKER",
    "PEP517_BUILD_BACKEND",
    "_PYPROJECT_HOOKS_BUILD_BACKEND",
    "UV_INTERNAL__BUILD_DIR",
];

/// The variable Deno sets, to `1`, for the lifecycle scripts of the npm
/// packages it installs, which it runs only for packages the developer has
/// allowed (`LIFECYCLE_SCRIPTS_RUNNING_ENV_VAR` in Deno's
/// `libs/npm_installer/lifecycle_scripts.rs`, set in `cli/npm.rs`; from
/// Deno's source, not yet seen running). Deno sets no `npm_lifecycle_event`
/// for them, so this is how they are known.
pub const DENO_LIFECYCLE_VARIABLE: &str = "DENO_INTERNAL_IS_LIFECYCLE_SCRIPT";

/// How many sessions deep [`Tracker::members`] looks inside a session.
pub const MEMBER_DEPTH: usize = 4;

/// Every variable whose presence alone, whatever its value, marks a
/// package's own code ([`Exec::build_env`]): the Python builds' and Deno's.
pub const MARKER_VARIABLES: [&str; 6] = [
    "PIP_REQ_TRACKER",
    "PIP_BUILD_TRACKER",
    "PEP517_BUILD_BACKEND",
    "_PYPROJECT_HOOKS_BUILD_BACKEND",
    "UV_INTERNAL__BUILD_DIR",
    DENO_LIFECYCLE_VARIABLE,
];

/// Whether the program at `path` is named as Cargo names a build script
/// ([`Matcher::CargoBuildScript`]).
fn cargo_build_script(path: &str) -> bool {
    path.rsplit('/').next().is_some_and(|n| n.starts_with("build-script-") || n.starts_with("build_script_"))
}

/// The variables that name a script's package and its version: those npm,
/// pnpm and Yarn set for an install script, and Cargo's for a build script.
pub const PACKAGE_VARIABLES: [&str; 4] = ["npm_package_name", "npm_package_version", "CARGO_PKG_NAME", "CARGO_PKG_VERSION"];

/// The most bytes kept of a claimed name, npm's own limit, and of a version.
const CLAIMED_NAME: usize = 214;
const CLAIMED_VERSION: usize = 64;

/// The package that the environment of `program`, which starts a session of
/// `kind`, says it is of, for the decision log alone: the script can set it
/// to anything, so nothing is decided by it. What is not printable ASCII,
/// or is a space, which no package's name or version holds, is a `?`. None for a Python or
/// Ruby build, whose environment names no package of its own.
pub fn claimed_package<'a>(kind: AgentKind, program: &str, environ: impl IntoIterator<Item = &'a [u8]>) -> Option<ClaimedPackage> {
    let [npm_name, npm_version, cargo_name, cargo_version] = PACKAGE_VARIABLES;
    let (name, version) = match kind {
        AgentKind::InstallScript => (npm_name, npm_version),
        AgentKind::BuildScript if cargo_build_script(program) => (cargo_name, cargo_version),
        _ => return None,
    };
    let (mut said_name, mut said_version) = (None, None);
    for entry in environ {
        let value = |of: &str| entry.strip_prefix(of.as_bytes()).and_then(|rest| rest.strip_prefix(b"=")).filter(|v| !v.is_empty());
        said_name = said_name.or(value(name));
        said_version = said_version.or(value(version));
    }
    let text = |v: &[u8], most: usize| -> String { v.iter().take(most).map(|b| if matches!(b, b'!'..=b'~') { char::from(*b) } else { '?' }).collect() };
    Some(ClaimedPackage { name: text(said_name?, CLAIMED_NAME), version: said_version.map(|v| text(v, CLAIMED_VERSION)) })
}

/// What separates the names in [`Exec::build_env`], and in a record's
/// `build_env`, when an environment holds more than one marker. No name in
/// [`MARKER_VARIABLES`] holds it.
pub const MARKER_SEPARATOR: &str = ",";

/// The dynamic linker's variables that can load other code into a program
/// whose own libraries are all present ([`Exec::dyld_env`]). From `man
/// dyld` on macOS 26: `DYLD_INSERT_LIBRARIES` loads libraries before the
/// program's own; `DYLD_LIBRARY_PATH` and `DYLD_FRAMEWORK_PATH` are searched
/// before a library's install name; the two `VERSIONED` paths override a
/// library with a newer one found there; `DYLD_IMAGE_SUFFIX` loads a
/// suffixed variant of every library; and `DYLD_SHARED_CACHE_DIR` runs a
/// process with another shared cache, which holds the system's libraries.
/// `DYLD_ROOT_PATH`, which put a prefix before every library path, is not in
/// that manual page; it is kept from older dyld, unverified on macOS 26.
///
/// Not counted: `DYLD_FALLBACK_LIBRARY_PATH` and
/// `DYLD_FALLBACK_FRAMEWORK_PATH`, searched only when a library is not found
/// at its install path, so they cannot replace one that is there; Cargo
/// sets the first for the programs it runs (seen with `cargo run`); the
/// `DYLD_PRINT_*` ones, which only log; and `DYLD_SHARED_REGION` alone,
/// which maps the same shared cache privately.
pub const LOADING_DYLD_VARIABLES: [&str; 8] = [
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_IMAGE_SUFFIX",
    "DYLD_VERSIONED_LIBRARY_PATH",
    "DYLD_VERSIONED_FRAMEWORK_PATH",
    "DYLD_ROOT_PATH",
    "DYLD_SHARED_CACHE_DIR",
];

/// The npm lifecycle events that run while packages are installed: a
/// package's own install scripts, `prepare`, which runs on install for the
/// project and for git dependencies, and `dependencies`, which runs when
/// `node_modules` changes.
pub const NPM_INSTALL_EVENTS: [&str; 8] = [
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "preprepare",
    "prepare",
    "postprepare",
    "dependencies",
];

impl Matcher {
    pub fn matches(&self, e: &Exec<'_>) -> bool {
        match self {
            Matcher::Path(p) => p == e.path || path_matches(e.path.strip_suffix(" (deleted)").unwrap_or(e.path), p),
            Matcher::FileName(n) => {
                let name = e.path.rsplit('/').next().unwrap_or_default();
                let name = name.strip_suffix(" (deleted)").unwrap_or(name);
                match n.strip_suffix('*') {
                    Some(start) => name.len() > start.len() && name.starts_with(start),
                    None => name == n,
                }
            }
            Matcher::SigningId(s) => e.signing_id == Some(s.as_str()),
            Matcher::Signed { team_id: t, signing_id: s } => {
                e.team_id == Some(t.as_str()) && e.signing_id == Some(s.as_str())
            }
            Matcher::NpmInstallScript => {
                e.npm_lifecycle_event.is_some_and(|ev| NPM_INSTALL_EVENTS.contains(&ev))
                    || e.has_marker(DENO_LIFECYCLE_VARIABLE)
            }
            Matcher::CargoBuildScript => cargo_build_script(e.path),
            Matcher::PythonBuild => PYTHON_BUILD_VARIABLES.iter().any(|v| e.has_marker(v)),
            Matcher::RubyBuild => e.script.is_some_and(gem_build),
            // npm, Homebrew and Bun put a link on the PATH, and Linux gives
            // an interpreter that link's own path, which names no package.
            Matcher::Script(p) => [e.script, e.real_script].into_iter().flatten().any(|s| script_matches(s, p)),
            Matcher::Platform(s) => e.platform && e.signing_id == Some(s.as_str()),
            Matcher::Packaged { path, file } => e.path == path && file.is_some() && e.file == *file,
        }
    }

    /// Whether an exec marks its process as a handler's by this matcher of
    /// one of the handler's own images: as [`Matcher::matches`], but for a
    /// packaged program by its path alone, or the path the kernel gives a
    /// file replaced since it started, `PATH (deleted)`, whatever file it
    /// runs: a mark only makes what the process starts a root, so it is not
    /// what the file must vouch for.
    pub fn marks_by_path(&self, e: &Exec<'_>) -> bool {
        match self {
            Matcher::Packaged { path, .. } => e.path == path || e.path.strip_suffix(" (deleted)") == Some(path.as_str()),
            m => m.matches(e),
        }
    }
}

/// A program whose children are code from outside: sshd's per-session
/// program, whose children are what a remote login runs, or a content
/// handler, such as a browser, which runs what a page or a document asks
/// of it. An untagged process that executes one of its own images is
/// marked with it, and a fork keeps the mark while it runs the same
/// image. Anything else a marked process executes starts a session of
/// `kind`, unless it is one of `children`; the marked process itself
/// stays in no session, so the handler's own work is not judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handler {
    /// The session what it starts is in.
    pub kind: AgentKind,
    /// Its own code, by every identity its images carry: an image of it a
    /// marked process executes keeps the mark and starts no session.
    pub own: Vec<Matcher>,
    /// What it may start that is no root, such as a browser's native
    /// messaging host: in no session, and marked as the handler's own
    /// images are, so that what it runs in turn, unless on these lists, is
    /// a root.
    pub children: Vec<Matcher>,
    /// Those of its own images whose process, once it runs as an account
    /// other than root, is itself the root of a session of `kind`: sshd's
    /// per-session program, whose process for the account serves the
    /// login's channels, forwarding among them, in its own code. It is judged
    /// from its first event as the account, and its children are in its
    /// session. Empty for a content handler.
    pub judged: Vec<Matcher>,
    /// Whether a process of this handler that executes another handler's
    /// own image, one of the same kind that chains too, starts no session:
    /// the new process carries that handler's mark instead, so that mail
    /// opening a link in the browser follows the chain and each handler's
    /// own work stays unjudged. Linux's content handlers chain; the Mac's
    /// keep apart, one's own image another's root.
    pub chains: bool,
    /// Whether it is a mediator, which starts programs a confined
    /// application asks for, so that its caller chooses each program, its
    /// arguments and its environment: its process is marked as a handler's
    /// is and its own work unjudged, but nothing it executes is held out of
    /// every session, its own image past its first included, and it
    /// neither chains nor lists children.
    pub mediates: bool,
}

/// The most handlers a tracker takes: an image's matches are kept as one
/// bit for each.
pub const MAX_HANDLERS: usize = 64;

/// sshd's own programs on macOS, by their platform signing identifiers, as
/// the chain from launchd to a remote shell showed them on macOS 26.6.2 and
/// 27.2: `sshd-session`, which sshd executes to serve one connection and which
/// every login record names, and `sshd-auth`, which a fork of it runs before
/// the login. The shell a fork of sshd-session runs for the login is neither.
pub const SSHD_OWN: [&str; 2] = ["com.apple.sshd-session", "com.apple.sshd-auth"];

/// The remote kind's handler: sshd's own programs. A login's root is
/// sshd-session's process for the account, the fork of sshd-session that
/// takes the account's identity once the login is made, as the chains
/// recorded on macOS 26 and 27 show it; its forks and the shell they run
/// are in its session. A login as root, whose process stays root, has its
/// first image that is not sshd's own code as its root instead. It lists
/// no child.
pub fn sshd() -> Handler {
    Handler {
        kind: AgentKind::Remote,
        own: SSHD_OWN.iter().map(|id| Matcher::Platform((*id).to_owned())).collect(),
        children: Vec::new(),
        judged: vec![Matcher::Platform(SSHD_OWN[0].to_owned())],
        chains: false,
        mediates: false,
    }
}

/// sshd's own programs on Linux, by their paths, each root's alone down
/// every folder on the distributions that ship it there: `/usr/sbin/sshd`,
/// which Ubuntu 24.04's OpenSSH 9.6p1 runs for the listener, for each
/// connection's monitor and for a login's own process alike; and, from OpenSSH
/// 9.8, the per-session program `sshd-session` and, from 10.0, `sshd-auth`,
/// at the paths Debian's, Fedora's and Arch's packaging use (unverified, no
/// such system was looked at).
pub const SSHD_OWN_ON_LINUX: [&str; 7] = [
    "/usr/sbin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-session",
    "/usr/lib/ssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/libexec/openssh/sshd-auth",
    "/usr/lib/ssh/sshd-auth",
];

/// The remote kind's handler on Linux: sshd's own programs, by their
/// paths. Its judged images are sshd's and `sshd-session`'s, whose fork
/// for a login takes the account's identity and serves the login, as the
/// chain recorded on Ubuntu 24.04 shows it; that process is its login's
/// root once it runs as the account, which Linux tells apart from its
/// tokens ([`Tracker::on_account`]). `sshd-auth`, which runs before the login,
/// is its own code alone.
pub fn sshd_on_linux() -> Handler {
    Handler {
        kind: AgentKind::Remote,
        own: SSHD_OWN_ON_LINUX.iter().map(|p| Matcher::Path((*p).to_owned())).collect(),
        children: Vec::new(),
        judged: SSHD_OWN_ON_LINUX[..4].iter().map(|p| Matcher::Path((*p).to_owned())).collect(),
        chains: false,
        mediates: false,
    }
}

/// Who a process runs as, where the platform reads it apart from the tokens
/// it gives, as Linux does: its tokens carry no users, so a login's change
/// of account, and whom a handler's process works for when it executes a
/// program, come this way. macOS gives none; its tokens carry the users.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// An account other than root, its real and effective user alike.
    User(u32),
    /// Root, in a login as root: its login user ID is root's.
    RootLogin,
    /// Root, in no login: a handler's own work as root, such as what PAM
    /// runs for sshd's monitor before a login's own process exists.
    Root,
    /// An account other than root that is no login's: one a handler runs a
    /// helper as, as sshd runs an `AuthorizedKeysCommand` as its own
    /// account before any login, or the handler's own account. Its work is the
    /// handler's, as root's in no login is.
    Helper,
}

/// A process the listing found listening beyond loopback, by its key, with
/// its code as the listing read it ([`Tracker::set_listeners`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub key: ProcessKey,
    pub path: String,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform: bool,
    /// For an interpreter, the script it runs.
    pub script: Option<String>,
    /// Its program's file, by its device and inode, where the platform
    /// reads them, as Linux does: its own code is then that file again,
    /// with the same script ([`FileId`]). None on macOS, whose code is known
    /// by its signature.
    pub file: Option<FileId>,
}

/// A program's file by the device and inode the kernel keeps for it, as
/// Linux reads them for a listener and for each image a listener's
/// process or child executes; never on macOS.
pub type FileId = (u64, u64);

/// What marks an untagged process as one whose children are roots: the
/// handler whose own code it runs, or a listener the listing found
/// ([`Tracker::set_listeners`]), whose own code is its image again or its
/// team's ([`OwnCode`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    kind: AgentKind,
    /// The handler, by its place in the tracker's list; none for a
    /// listener.
    handler: Option<u8>,
    /// Marked by the listing itself, not at a fork: the listeners
    /// [`Tracker::set_listeners`] counts.
    listed: bool,
    /// The image is one of its handler's [`Handler::judged`] images.
    judged: bool,
    /// For a listener, its own code: an image it executes that this owns
    /// keeps the mark. None for a handler's, whose own code is its list.
    code: Option<OwnCode>,
    /// For a handler's, the file the marked image runs, where the platform
    /// read it: that very file run again is its own, whatever its path names
    /// now, as a browser running itself again after an upgrade replaced it.
    /// None for a listener's.
    file: Option<FileId>,
    /// For a listener's, the image the listing marked, which each copy its
    /// forks take keeps, so that taking that mark away takes theirs. None for a
    /// handler's.
    from: Option<ProcessKey>,
}

/// An executable that starts an agent session when run outside one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRule {
    pub kind: AgentKind,
    pub matcher: Matcher,
}

/// An exec as the tracker needs it. The new image's token is kept whole, as
/// a session it starts names its root by it ([`AgentTag::root_token`]); of
/// the others only the keys are read.
#[derive(Clone, Debug)]
pub struct Exec<'a> {
    /// The new image's token.
    pub token: ProcessToken,
    /// The process's token before the exec, if known. Exec keeps the pid but
    /// changes the generation, so this links the two images of one process.
    pub prior_token: Option<ProcessToken>,
    /// The parent's token, from `parent_audit_token` (message version 4+) on
    /// macOS.
    pub parent_token: Option<ProcessToken>,
    pub path: &'a str,
    pub signing_id: Option<&'a str>,
    /// The team ID Endpoint Security reports; none for platform and ad-hoc
    /// signed binaries.
    pub team_id: Option<&'a str>,
    /// `npm_lifecycle_event` in the new image's environment, if set.
    pub npm_lifecycle_event: Option<&'a str>,
    /// The names of the package marker variables in the new image's
    /// environment ([`MARKER_VARIABLES`]), if any is set: a Python build's,
    /// or Deno's for a lifecycle script. Every one set is kept, in that
    /// list's order, joined by [`MARKER_SEPARATOR`], so each rule sees its
    /// own marker whatever else is there; a record from before held the
    /// first alone, which reads the same ([`Exec::has_marker`]).
    pub build_env: Option<&'a str>,
    /// The script the new image runs, if it runs one: the file Endpoint
    /// Security names for a script run through its first line, or else an
    /// interpreter's script argument ([`script_argument`]) as a path from
    /// `/` ([`script_path`]).
    pub script: Option<&'a str>,
    /// The script's real path, every link resolved, where that is known:
    /// Endpoint Security's script file is one already, and an interpreter's
    /// script argument is resolved ([`real_path`]) only where the exec's
    /// own-ness turns on it. Whether the new image runs its session's
    /// agent's script is read from this ([`Tracker::is_own`]).
    pub real_script: Option<&'a str>,
    /// Whether the new image's environment sets one of
    /// [`LOADING_DYLD_VARIABLES`] ([`Tracker::started_with_dyld`]).
    pub dyld_env: bool,
    /// Whether the new image is a platform binary, Apple's own, as Endpoint
    /// Security reports it ([`Matcher::Platform`]); false where it is not
    /// known, as on Linux.
    pub platform: bool,
    /// The new image's file, where the platform reads it ([`FileId`]): on
    /// Linux, for an exec by or below a listener, so that its own code is
    /// known; None elsewhere.
    pub file: Option<FileId>,
}

impl Exec<'_> {
    /// Whether the marker variable `name` is among those in
    /// [`Exec::build_env`].
    pub fn has_marker(&self, name: &str) -> bool {
        self.build_env.is_some_and(|names| names.split(MARKER_SEPARATOR).any(|n| n == name))
    }
}

/// An exec allowed but not yet seen to happen: another client can still
/// refuse it, and then the process carries on as its old image. The tree is
/// keyed by [`ProcessKey`], never by users, which change when a process
/// calls setuid, as `sudo` does before running a command: keyed by them,
/// such a process would drop out of its session.
#[derive(Debug)]
struct PendingExec {
    image: ProcessKey,
    prior: Option<ProcessKey>,
    tag: Option<AgentTag>,
    dyld_env: bool,
    /// The mark the new image will carry, if untagged ([`Handler`]).
    mark: Option<Mark>,
    /// Whether nothing it came from is known ([`Tracker::unplaced`]).
    unplaced: bool,
}

/// A process already running when tracking starts, as the process table
/// shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    /// Whole, as for an exec: a session root names its root by it.
    pub token: ProcessToken,
    /// Its parent's pid now: launchd's once the process that started it
    /// has exited.
    pub ppid: u32,
    /// Whether it has called exec since it was forked. If not, its image is
    /// a copy of its parent's.
    pub exec: bool,
    pub path: String,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub npm_lifecycle_event: Option<String>,
    pub build_env: Option<String>,
    /// The script it runs, as for an exec, its links resolved.
    pub script: Option<String>,
    /// Its script argument's real path, as [`real_path`] gives it.
    pub real_script: Option<String>,
    /// Whether the environment in its argument area sets one of
    /// [`LOADING_DYLD_VARIABLES`], as for an exec.
    pub dyld_env: bool,
    /// Whether its image is a platform binary, as for an exec.
    pub platform: bool,
    /// Who it runs as, where the platform reads it apart from its token
    /// ([`Account`]); None where it does not, as on macOS.
    pub account: Option<Account>,
    /// Its program's file, as for an exec ([`FileId`]).
    pub file: Option<FileId>,
}

/// Why [`Tracker::open`] opened no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRefused {
    /// The processes already running are not known yet.
    NotSeeded,
    /// The image is not recorded.
    Unknown,
    /// The image is in a session already, which it keeps.
    InSession,
    /// An exec of the process is still pending, whose new image's session
    /// was decided without this one.
    ExecPending,
}

/// What [`Tracker::seed`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seeded {
    /// Running processes added to the tree.
    pub added: usize,
    /// Of those, the ones in a session, and the sessions' roots.
    pub tagged: usize,
    pub roots: usize,
    /// The changes made before the seed, made again over it in order; none
    /// if they were not all kept, when the seed only added processes no
    /// change had recorded.
    pub replayed: Option<usize>,
}

/// The most changes a tracker keeps for its seed (`Tracker::seed`).
pub const MAX_KEPT: usize = 100_000;

/// A change to the tree, as kept until the seed.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// The parent whole, since who it runs as can make it a login's root
    /// ([`Handler::judged`]).
    Fork { child: ProcessKey, parent: ProcessToken },
    AuthExec(Image),
    Exec(Image),
    Exit(ProcessKey),
    /// A change of who an image runs as ([`Tracker::on_account`]).
    Account { token: ProcessToken, account: Account },
}

/// An exec as the tree records it: the new image's token, the keys before
/// it, and the rules its new image matched, by index.
#[derive(Clone, Copy, Debug)]
struct Image {
    token: ProcessToken,
    prior: Option<ProcessKey>,
    parent: Option<ProcessKey>,
    matched: Matched,
    dyld_env: bool,
    /// Who the process runs as, where the platform said ([`Account`]).
    account: Option<Account>,
    /// Whether this exec's own path is [`Tracker::cli_path`]'s.
    cli: bool,
}

/// The first rule an image matches, and the first rule of a kind whose
/// profile nests, a script's (`model::Profile::nests`); and, for
/// the agents that are scripts ([`Matcher::Script`]) or known by their
/// programs ([`known_by_program`]), the agent whose root rule its script or
/// program matches, and the agent whose script it runs by its real path, or
/// whose program it is.
#[derive(Clone, Copy, Debug)]
struct Matched {
    any: Option<usize>,
    script: Option<usize>,
    script_agent: Option<AgentKind>,
    runs: Option<AgentKind>,
    /// The handlers whose own code it is, those that list it as a child,
    /// and those that judge its process as the account's, a bit each by
    /// their place in the tracker's list.
    own: u64,
    child: u64,
    judged: u64,
    /// The handlers whose own images it is by their path alone
    /// ([`Matcher::marks_by_path`]), by which an unmarked process is marked.
    marks: u64,
    /// Its file, where the platform read it ([`Exec::file`]).
    file: Option<FileId>,
    /// Its code's prints, once a listener is marked ([`OwnCode`]).
    code: Option<OwnCode>,
}

/// Whether the processes already running are known yet.
#[derive(Debug)]
enum Seed {
    /// Not yet: every change so far, to make again over them.
    Waiting(Vec<Change>),
    /// Not yet, and more changes came than `MAX_KEPT`.
    Overflowed,
    Done,
}

#[derive(Debug)]
pub struct Tracker {
    rules: Vec<RootRule>,
    procs: HashMap<ProcessKey, Option<AgentTag>>,
    /// The images in `procs` that are their session's own agent process
    /// ([`Tracker::is_own`]).
    own: HashSet<ProcessKey>,
    /// The images in `procs` started with one of [`LOADING_DYLD_VARIABLES`]
    /// in their environment ([`Tracker::started_with_dyld`]).
    dyld: HashSet<ProcessKey>,
    /// The images lineage cannot show to be outside every session though it
    /// records them so ([`Tracker::unproven`]).
    unproven: HashSet<ProcessKey>,
    /// Running processes the platform found orphaned, given before the seed
    /// ([`Tracker::note_orphans`]).
    orphans: HashSet<ProcessKey>,
    /// The images the seed put in a login by its audit session
    /// ([`Tracker::adopt_by_audit_session`]), with the tag each got and the
    /// login's. Their ancestry does not show it, so an event of how one came
    /// to be, applied with the seed or after it, does not take it out
    /// ([`Tracker::as_adopted`]).
    adopted: HashMap<ProcessKey, (AgentTag, AgentTag)>,
    /// The images that inherited no session only because nothing they came
    /// from was known; a rule may have started one at it since
    /// ([`Tracker::is_unplaced`]). What one still outside every session becomes
    /// keeps the tag the seed gave it, as one that came from an unknown image
    /// does.
    unplaced: HashSet<ProcessKey>,
    /// At most one per process, by pid.
    pending: HashMap<u32, PendingExec>,
    seed: Seed,
    /// The programs whose children are code from outside, each behind its
    /// switch; none unless one is on.
    handlers: Vec<Handler>,
    /// The untagged images in `procs` that are marked ([`Handler`]).
    marks: HashMap<ProcessKey, Mark>,
    /// Whether a listing has marked a listener, after which each exec's
    /// code is printed for its own-code test ([`OwnCode`]); never, with
    /// every switch off.
    listening: bool,
    /// The keys those prints are made with, this tracker's own and random,
    /// so no one can choose code whose print matches a listener's.
    prints: std::collections::hash_map::RandomState,
    /// The session around each session lineage has tracked a process of,
    /// by the session's name, kept while anything of it or of a session
    /// inside it runs, so the chain from an inner session reaches the
    /// outermost though none of a middle session's own processes is left, and
    /// found at once.
    outers: HashMap<String, OuterNote>,
    /// How many sessions [`Tracker::outers`] may name before those nothing
    /// runs inside are forgotten.
    outers_at: usize,
    /// Images in a session lately replaced or ended
    /// ([`Tracker::attribute_recent`]).
    departed: Departures,
    /// When the seed was first given ([`Tracker::seeded_at`]).
    seeded_at: Option<std::time::Instant>,
    /// The real path of Guard's own CLI image, `guard` as installed,
    /// against which each exec's own path is compared, so
    /// [`Tracker::root_called_by_cli`] can tell whether a session's root
    /// was itself exec'd by that image. `None` until the caller sets it
    /// ([`Tracker::with_cli_path`]), which every tracker already in the
    /// tree stays valid without: unset, every check against it answers
    /// `false`, as if Guard's CLI had never been seen, never favouring
    /// the probing tripwire's own exemption by a wrong default.
    cli_path: Option<String>,
    /// The images in `procs` whose own, current program is
    /// [`Tracker::cli_path`]'s, propagated through a fork that has not
    /// exec'd since, as [`Tracker::dyld`] is.
    cli: HashSet<ProcessKey>,
    /// The images that became a session's own root only because
    /// [`Tracker::seed`] rebuilt them from the process table already
    /// running, never from an exec this tracker watched live: a process
    /// reparented to launchd and orphaned across a `guardd` restart, say, is
    /// seen only this way. Checked by [`Tracker::root_seeded`]; meaningful only
    /// for an image that is in fact some session's own root. Cleared, and
    /// rebuilt, at the first seed's own reset point, as [`Tracker::cli`] is, so
    /// an image the table scan momentarily mismarks, right before the
    /// queued change that corrects it is replayed ([`Tracker::mark_root`]'s own
    /// doc explains the shape), starts that correction from nothing rather than
    /// from whatever a still-earlier cycle happened to leave here; unlike
    /// [`Tracker::cli_rooted`], which is not cleared, this is always
    /// rebuilt fresh and correctly by the very same seed call either way.
    seeded_roots: HashSet<ProcessKey>,
    /// The images that became a session's own root by an exec, live or
    /// seeded, whose own parent, at that exact moment, was itself running
    /// [`Tracker::cli_path`]'s image AND was not itself started with a
    /// `DYLD_` variable (evidence of code injected into the parent's own copy
    /// of Guard's CLI): recorded once, permanently, when the root's own
    /// tag was made, never re-read from the parent later, which may since
    /// have exited or exec'd again. Checked by
    /// [`Tracker::root_called_by_cli`].
    cli_rooted: HashSet<ProcessKey>,
}

/// The fewest sessions around sessions kept before any is forgotten.
const OUTERS_KEPT: usize = 1024;

/// How long the note of a session nothing of which runs is kept.
pub const OUTER_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// The most notes kept, ended ones within their grace among them.
const OUTERS_MOST: usize = 65_536;

/// How long an image in a session is still found by
/// [`Tracker::attribute_recent`] after an exec replaced it or it ended. A
/// question about a network flow can arrive after the image that made the
/// flow is gone: the filter holds a flow for up to eight seconds before it
/// drops it unanswered, and the image can exec or exit at any point after
/// the flow was made. The time between a flow being made and its reaching
/// the filter is not measured, so the grace outlasts the hold several times
/// over rather than by a narrow margin.
pub const DEPARTED_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// The most departed images kept. Past it the oldest is forgotten, and for
/// the grace after, an image found nowhere is in doubt rather than taken
/// for one outside any session ([`Recent::Doubt`]), so a session cannot
/// push its own image out by executing many others. Room for sessions
/// executing two thousand programs a second throughout the grace.
pub const DEPARTED_MOST: usize = 65_536;

/// What [`Tracker::attribute_recent`] finds for an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recent {
    /// In this session, now or within [`DEPARTED_GRACE`] of its departure.
    Session(AgentTag),
    /// Recorded, or its parent recorded, in no session.
    Outside,
    /// Never recorded, nor departed within the grace, nor its parent known.
    Unknown,
    /// As [`Recent::Unknown`], but a departure within the grace was
    /// forgotten for room, so the image may be that one.
    Doubt,
}

/// An image in a session that an exec replaced or that ended, kept for
/// [`DEPARTED_GRACE`]: its tag, or, for a handler's judged image in no
/// session, the kind its mark gives ([`Tracker::judged_as`]).
#[derive(Clone, Debug)]
struct Departed {
    tag: Option<AgentTag>,
    judged: Option<AgentKind>,
    at: std::time::Instant,
}

/// The departed images, apart from the live tree, which never reads them.
#[derive(Debug, Default)]
struct Departures {
    by_key: HashMap<ProcessKey, Departed>,
    order: std::collections::VecDeque<(std::time::Instant, ProcessKey)>,
    /// When the latest departure forgotten for room departed.
    crowded_out: Option<std::time::Instant>,
}

impl Departures {
    fn note(&mut self, key: ProcessKey, tag: Option<AgentTag>, judged: Option<AgentKind>, now: std::time::Instant) {
        self.expire(now);
        while self.by_key.len() >= DEPARTED_MOST {
            let Some((at, k)) = self.order.pop_front() else { break };
            if self.by_key.get(&k).is_some_and(|d| d.at == at) {
                self.by_key.remove(&k);
                self.crowded_out = Some(self.crowded_out.map_or(at, |c| c.max(at)));
            }
        }
        self.by_key.insert(key, Departed { tag, judged, at: now });
        self.order.push_back((now, key));
    }

    fn expire(&mut self, now: std::time::Instant) {
        while let Some(&(at, k)) = self.order.front() {
            if now.saturating_duration_since(at) <= DEPARTED_GRACE {
                break;
            }
            self.order.pop_front();
            if self.by_key.get(&k).is_some_and(|d| d.at == at) {
                self.by_key.remove(&k);
            }
        }
    }

    fn found(&self, key: ProcessKey, now: std::time::Instant) -> Option<&Departed> {
        self.by_key.get(&key).filter(|d| now.saturating_duration_since(d.at) <= DEPARTED_GRACE)
    }

    fn crowded(&self, now: std::time::Instant) -> bool {
        self.crowded_out.is_some_and(|at| now.saturating_duration_since(at) <= DEPARTED_GRACE)
    }
}

/// The session around a session, as lineage noted it, and when a count
/// first found nothing of the session, or inside it, running.
#[derive(Clone, Debug)]
struct OuterNote {
    outer: Outer,
    gone: Option<std::time::Instant>,
}

/// A listener's own code, or an image's, as prints of it: the image, by its
/// signing identifier for one of Apple's, by its path and signing identifier
/// for any other, each with the script it runs; and its team, for one a team
/// signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnCode {
    image: u64,
    team: Option<u64>,
}

impl OwnCode {
    /// Whether `other` is this code's own: the same image, or one signed by
    /// the same team.
    fn owns(self, other: OwnCode) -> bool {
        self.image == other.image || (self.team.is_some() && self.team == other.team)
    }
}

impl Tracker {
    /// The prints of a program's code ([`OwnCode`]).
    fn print(&self, path: &str, signing_id: Option<&str>, team_id: Option<&str>, platform: bool, script: Option<&str>, file: Option<FileId>) -> OwnCode {
        use std::hash::BuildHasher;
        // Any other than Apple's own is its file, by path and signing
        // identifier, whatever script it runs: the listing finds an
        // interpreter's script by the name it was started as too, an exec
        // only for an interpreter lineage knows by its file's name. Where
        // the platform reads the file itself, as Linux does, it is that file
        // by device and inode, with its script, so that another file put at
        // its path, or the same interpreter running another script, is not
        // its own; an image whose file was not read is printed by its path,
        // which no such print matches.
        let image = match (file, platform) {
            (Some((dev, ino)), _) => self.prints.hash_one(("file", dev, ino, script)),
            (None, true) => self.prints.hash_one(("platform", signing_id, script)),
            (None, false) => self.prints.hash_one(("path", path, signing_id)),
        };
        OwnCode { image, team: team_id.map(|t| self.prints.hash_one(("team", t))) }
    }
    /// A tracker that knows no process yet. Until [`Tracker::seed`] gives it
    /// the processes already running, it keeps each change it records, up
    /// to [`MAX_KEPT`].
    pub fn new(rules: Vec<RootRule>) -> Self {
        Tracker::with_handlers(rules, Vec::new())
    }

    /// As [`Tracker::new`], with the handlers whose children are roots of
    /// their own kind ([`Handler`]), at most [`MAX_HANDLERS`]; any past
    /// that are left out, and the configuration refuses more. With none,
    /// it is [`Tracker::new`]'s tracker exactly.
    pub fn with_handlers(rules: Vec<RootRule>, mut handlers: Vec<Handler>) -> Self {
        handlers.truncate(MAX_HANDLERS);
        Tracker {
            rules,
            procs: HashMap::new(),
            own: HashSet::new(),
            dyld: HashSet::new(),
            unproven: HashSet::new(),
            adopted: HashMap::new(),
            unplaced: HashSet::new(),
            orphans: HashSet::new(),
            pending: HashMap::new(),
            seed: Seed::Waiting(Vec::new()),
            handlers,
            marks: HashMap::new(),
            listening: false,
            prints: std::collections::hash_map::RandomState::new(),
            outers: HashMap::new(),
            outers_at: OUTERS_KEPT,
            departed: Departures::default(),
            seeded_at: None,
            cli_path: None,
            cli: HashSet::new(),
            seeded_roots: HashSet::new(),
            cli_rooted: HashSet::new(),
        }
    }

    /// Sets the real path of Guard's own CLI image, `guard` as installed,
    /// which [`Tracker::root_called_by_cli`] compares a session root's own
    /// exec's parent against. A tracker made without calling this never
    /// recognises Guard's CLI, so every tracker already in the tree, tests
    /// included, stays valid with no change.
    #[must_use]
    pub fn with_cli_path(mut self, path: impl Into<String>) -> Tracker {
        self.cli_path = Some(path.into());
        self
    }

    /// A process tracked, in the session `tag` names or in none, and the
    /// session around its session noted.
    fn track(&mut self, key: ProcessKey, tag: Option<AgentTag>) {
        self.note_outer(tag.as_ref());
        self.procs.insert(key, tag);
    }

    /// The session around `tag`'s session, noted; and once more sessions
    /// are noted than were kept at the last count, those nothing runs inside
    /// forgotten.
    fn note_outer(&mut self, tag: Option<&AgentTag>) {
        let Some((session, outer)) = tag.and_then(|t| Some((&t.session, t.outer.as_ref()?))) else { return };
        if self.outers.get(session).map(|n| &n.outer) != Some(outer) {
            self.outers.insert(session.clone(), OuterNote { outer: outer.clone(), gone: None });
            if self.outers.len() > self.outers_at {
                self.forget_ended_outers();
            }
        }
    }

    /// Add the processes already running, read from the process table once
    /// the client has subscribed, so a restart does not release a session
    /// in progress. Each process gets the tag it would have got at exec,
    /// walking its ancestry from the oldest down, so the same rules apply;
    /// one that has not exec'd since its fork shares its parent's session.
    ///
    /// Events keep arriving while the table is read. So the tree is rebuilt
    /// from the table, and every change recorded since the tracker was made
    /// is made again over it, in order: an event the table already reflects
    /// changes nothing, a later one wins, and a process that exited is not
    /// added back. A change that knows neither the process it came from nor
    /// its parent, or knows them only from such a change, never replaces what
    /// the table showed. If more changes came than were kept, the table only
    /// adds processes no change recorded.
    pub fn seed(&mut self, running: &[Running]) -> Seeded {
        self.seed_with(running, &[])
    }

    /// Before the seed: the running processes the platform found orphaned,
    /// as a process a session left running before a restart is, its parent
    /// gone. Each the seed then records in no session is unproven, and so is
    /// every process below it in the seed's table, and every process any of
    /// them forks or becomes ([`Tracker::unproven`]).
    pub fn note_orphans(&mut self, keys: impl IntoIterator<Item = ProcessKey>) {
        self.orphans.extend(keys);
    }

    /// Whether the image `key` is one lineage records in no session but
    /// cannot show is outside every session: an orphan found at the seed,
    /// a process below it then, or a process any of them forked or became
    /// since. An image whose exec is still pending is as the one it replaced.
    /// Enforcement takes it as recorded; only what is shown to it, and counted
    /// for it, asks.
    pub fn unproven(&self, key: ProcessKey) -> bool {
        let is = |k: &ProcessKey| self.unproven.contains(k);
        is(&key) || self.pending.get(&key.pid).is_some_and(|p| p.image == key && p.prior.as_ref().is_some_and(is))
    }

    /// The orphans noted before the seed, and every process below one in
    /// `running`, the seed's table, that the seed recorded in no session:
    /// a job's wrapper and the program it runs, as `nohup sh -c TOOL &`
    /// leaves them.
    fn mark_orphans(&mut self, running: &[Running]) {
        let mut children: HashMap<u32, Vec<ProcessKey>> = HashMap::new();
        for r in running {
            children.entry(r.ppid).or_default().push(r.token.key);
        }
        let mut below: Vec<ProcessKey> = mem::take(&mut self.orphans).into_iter().collect();
        let mut seen = HashSet::new();
        while let Some(k) = below.pop() {
            if !seen.insert(k) {
                continue;
            }
            if matches!(self.lookup(k), Some(None)) {
                self.unproven.insert(k);
            }
            below.extend(children.get(&k.pid).into_iter().flatten().copied());
        }
    }

    /// As [`Tracker::seed`], with the sessions opened at named processes
    /// ([`Tracker::open`]) given again, as after a restart or a rebuild:
    /// each running process whose key is the root of one of `opened` has
    /// that tag, and every process below it is judged inside it, as when
    /// it started, so a script below it starts a session of its own that
    /// keeps the opened one as its outer one, and an agent below it stays
    /// in it.
    pub fn seed_with(&mut self, running: &[Running], opened: &[AgentTag]) -> Seeded {
        self.seed_all(running, opened, None)
    }

    /// As [`Tracker::seed`], with the listing made just before the table
    /// was read: each of `listeners` the table holds in no session is marked
    /// with `kind` as [`Tracker::set_listeners`] would mark it, before the
    /// processes below it are judged, so what it started before `guardd` did is
    /// in the session it would have been seen to start, and its forks that have
    /// not executed keep the mark.
    pub fn seed_listening(&mut self, running: &[Running], kind: AgentKind, listeners: &[Listener]) -> Seeded {
        self.seed_all(running, &[], Some((kind, listeners)))
    }

    /// [`Tracker::seed_with`] and [`Tracker::seed_listening`] at once: the
    /// sessions opened at named processes given again, and the listeners a
    /// listing found marked, as Linux seeds lineage with the exposed switch
    /// on, where a CI step's session may be open too.
    pub fn seed_with_listening(&mut self, running: &[Running], opened: &[AgentTag], kind: AgentKind, listeners: &[Listener]) -> Seeded {
        self.seed_all(running, opened, Some((kind, listeners)))
    }

    fn seed_all(&mut self, running: &[Running], opened: &[AgentTag], listening: Option<(AgentKind, &[Listener])>) -> Seeded {
        // Each exec's code is printed from the first process judged.
        if listening.is_some_and(|(_, l)| !l.is_empty()) {
            self.listening = true;
        }
        let mut seeded = Seeded::default();
        self.seeded_at.get_or_insert_with(std::time::Instant::now);
        match mem::replace(&mut self.seed, Seed::Done) {
            Seed::Waiting(changes) => {
                self.procs.clear();
                self.outers.clear();
                self.own.clear();
                self.dyld.clear();
                self.unproven.clear();
                self.adopted.clear();
                self.unplaced.clear();
                self.pending.clear();
                self.marks.clear();
                // `cli` and `seeded_roots` are cleared the same way the
                // maps above already are, so `add_running` and the
                // replay that follows rebuild both fresh and consistent
                // with `procs`, rather than the replay correcting a
                // mismark `add_running` only just made against a map
                // this reset left untouched. `cli_rooted` is deliberately NOT
                // cleared here: unlike the other two, it is insert-only by
                // design (its own doc comment says why), so clearing it
                // and trusting `add_running` to rebuild it would lose a
                // genuine record for a root whose own CLI parent has
                // since exited and so is no longer in `running` at all,
                // exactly what that design exists to survive.
                self.cli.clear();
                self.seeded_roots.clear();
                self.add_running(running, opened, listening, &mut seeded);
                // Before the changes made meanwhile, so an orphan's forks
                // among them are unproven too.
                self.mark_orphans(running);
                for c in &changes {
                    self.apply(c);
                }
                seeded.replayed = Some(changes.len());
            }
            Seed::Overflowed | Seed::Done => {
                self.add_running(running, opened, listening, &mut seeded);
                self.mark_orphans(running);
            }
        }
        seeded
    }

    fn add_running(&mut self, running: &[Running], opened: &[AgentTag], listening: Option<(AgentKind, &[Listener])>, seeded: &mut Seeded) {
        let mut by_pid = HashMap::with_capacity(running.len());
        for (i, r) in running.iter().enumerate() {
            by_pid.entry(r.token.key.pid).or_insert(i);
        }
        let parent_of = |i: usize| by_pid.get(&running[i].ppid).copied().filter(|&p| p != i);
        let mut tags: Vec<Option<Option<AgentTag>>> = vec![None; running.len()];
        // Whether each is its session's own agent process, set with its tag,
        // whether it was started with a `DYLD_` variable, and its mark.
        let mut owns = vec![false; running.len()];
        let mut dylds = vec![false; running.len()];
        // Whether each, right now, runs Guard's own CLI image
        // (`Tracker::cli_path`), the same way `dylds` is kept, for
        // `cli_rooted`'s own check at the moment a running process below it
        // is found to be a brand-new session root.
        let mut clis = vec![false; running.len()];
        let mut marks: Vec<Option<Mark>> = vec![None; running.len()];
        let mut chain = Vec::new();
        for i in 0..running.len() {
            // The ancestors not yet tagged, from this process up; a loop,
            // which only a table read while it changed could show, ends it.
            let mut at = Some(i);
            while let Some(j) = at
                && tags[j].is_none()
                && !chain.contains(&j)
            {
                chain.push(j);
                at = parent_of(j);
            }
            // From the oldest down, so each inherits from its parent's tag.
            while let Some(j) = chain.pop() {
                let r = &running[j];
                let parent = parent_of(j);
                let image = r.token.key;
                let (tag, own, dyld, cli, marked) = match self.lookup(image) {
                    Some(known) => (known, self.own.contains(&image), self.dyld.contains(&image), self.cli.contains(&image), self.mark_of(image)),
                    None => {
                        let inherited = parent.and_then(|p| tags[p].clone().flatten());
                        let parent_own = parent.is_some_and(|p| owns[p]);
                        let parent_mark = parent.and_then(|p| marks[p]);
                        let (tag, own, marked) = match opened.iter().find(|t| t.root_token.key == image) {
                            Some(t) => (Some(t.clone()), false, None),
                            None => self.running_tag(r, inherited, parent_own, parent.map(|p| running[p].token), parent_mark),
                        };
                        // A listener the listing before the seed found, in
                        // no session and marked by nothing else.
                        let marked = match (&tag, marked, listening) {
                            (None, None, Some((kind, ls))) => ls.iter().find(|l| l.key == image).map(|l| Mark {
                                kind,
                                handler: None,
                                listed: true,
                                judged: false,
                                code: Some(self.print(&l.path, l.signing_id.as_deref(), l.team_id.as_deref(), l.platform, l.script.as_deref(), l.file)),
                                from: Some(image),
                                file: None,
                            }),
                            (_, m, _) => m,
                        };
                        // One that has not exec'd since its fork runs a copy
                        // of its parent's image, so it carries what that was
                        // started with, as at a fork.
                        let dyld = r.dyld_env || (!r.exec && parent.is_some_and(|p| dylds[p]));
                        let cli = self.is_cli_path(&r.path) || (!r.exec && parent.is_some_and(|p| clis[p]));
                        self.track(image, tag.clone());
                        self.mark(image, own);
                        self.mark_dyld(image, dyld);
                        self.mark_cli(image, cli);
                        self.set_mark(image, marked);
                        seeded.added += 1;
                        if let Some(t) = &tag {
                            seeded.tagged += 1;
                            let fresh_root = t.root_token == r.token;
                            seeded.roots += usize::from(fresh_root);
                            // Never from an exec watched live, whatever its
                            // own parent is running: the seed read this
                            // process already running, so this tracker never
                            // saw the exec that made it a root.
                            if fresh_root {
                                // The parent must itself be running Guard's
                                // CLI image AND not itself be carrying a
                                // `DYLD_` variable: a session that injects
                                // code into its own copy of `guard`, then
                                // has that injected `guard` exec the probe,
                                // must not pass this check merely because
                                // the parent's own path still matches; `guard`
                                // is signed with the hardened runtime too
                                // (`packaging/make-payload.sh`), so this is
                                // defence in depth, not the only guard against
                                // it.
                                let parent_cli = parent.is_some_and(|p| clis[p] && !dylds[p]);
                                self.mark_root(image, parent_cli, true);
                            }
                        }
                        (tag, own, dyld, cli, marked)
                    }
                };
                tags[j] = Some(tag);
                owns[j] = own;
                dylds[j] = dyld;
                clis[j] = cli;
                marks[j] = marked;
            }
        }
        self.adopt_by_audit_session(running, &parent_of, &tags, &marks, seeded);
    }

    /// A remote login's members that have left its tree, such as a
    /// multiplexer's server started over SSH, are put back in its
    /// session by the audit session they share with its root, which sshd
    /// begins for each login and only root can change. A login's audit
    /// session counts only where it is its own: not launchd's, and carried
    /// by no ancestor of its root but sshd's own marked code, so it began
    /// with the login. Processes in no session and unmarked are taken, and
    /// a session's root below no parent in a session, a script or an agent
    /// the login started and detached, is held inside it; only by a login whose
    /// root the seed rebuilt: a login that has ended leaves no root, and its
    /// members are released, as an agent's detached jobs are.
    fn adopt_by_audit_session(
        &mut self,
        running: &[Running],
        parent_of: &dyn Fn(usize) -> Option<usize>,
        tags: &[Option<Option<AgentTag>>],
        marks: &[Option<Mark>],
        seeded: &mut Seeded,
    ) {
        if self.handlers.iter().all(|h| h.kind != AgentKind::Remote) {
            return;
        }
        let asid = |i: usize| running[i].token.users.asid;
        let launchd = running.iter().position(|r| r.token.key.pid == 1).map(asid);
        let mut logins: HashMap<u32, AgentTag> = HashMap::new();
        for (i, r) in running.iter().enumerate() {
            let Some(Some(tag)) = &tags[i] else { continue };
            if tag.kind != AgentKind::Remote || tag.root_token.key != r.token.key || Some(asid(i)) == launchd {
                continue;
            }
            let mut own = true;
            let mut at = parent_of(i);
            while let Some(a) = at {
                if asid(a) == asid(i) && marks[a].is_none_or(|m| m.kind != AgentKind::Remote) {
                    own = false;
                    break;
                }
                at = parent_of(a);
            }
            if own {
                logins.entry(asid(i)).or_insert_with(|| tag.clone());
            }
        }
        if logins.is_empty() {
            return;
        }
        // A session's root the seed started from its own rule below no parent
        // in a session, a script or an agent the login started that has left
        // its tree, carries the login's audit session too, and is held inside
        // the login, as live tracking held it, with every process of its
        // session and each session started inside it; never a session of code
        // from outside, a login's own among them.
        let mut inside: Vec<(String, AgentTag)> = Vec::new();
        for (i, r) in running.iter().enumerate() {
            if let Some(Some(tag)) = &tags[i]
                && tag.root_token.key == r.token.key
                && tag.outer.is_none()
                && !tag.kind.profile().asking_refused
                && parent_of(i).is_none_or(|p| matches!(tags[p], Some(None)))
                && let Some(login) = logins.get(&asid(i))
            {
                inside.push((tag.session.clone(), login.clone()));
            }
        }
        for (session, login) in &inside {
            let held = Outer { kind: login.kind, session: login.session.clone(), outside: login.outside_above() };
            let below = held.outside.or_else(|| held.kind.profile().asking_refused.then_some(held.kind));
            for (k, t) in &mut self.procs {
                let Some(t) = t else { continue };
                if &t.session == session && t.outer.is_none() {
                    t.outer = Some(held.clone());
                } else if let Some(o) = t.outer.as_mut()
                    && &o.session == session
                    && o.outside.is_none()
                {
                    o.outside = below;
                } else {
                    continue;
                }
                self.adopted.insert(*k, (t.clone(), login.clone()));
            }
        }
        // The sessions around sessions as the seed has just made them.
        if !inside.is_empty() {
            let noted: Vec<AgentTag> = self.procs.values().flatten().filter(|t| t.outer.is_some()).cloned().collect();
            for t in &noted {
                self.note_outer(Some(t));
            }
        }
        for (i, r) in running.iter().enumerate() {
            if matches!(tags[i], Some(None))
                && marks[i].is_none()
                && let Some(tag) = logins.get(&asid(i))
                && matches!(self.procs.get(&r.token.key), Some(None))
            {
                self.track(r.token.key, Some(tag.clone()));
                self.adopted.insert(r.token.key, (tag.clone(), tag.clone()));
                seeded.tagged += 1;
            }
        }
    }

    /// A running process's tag, from its parent's, and whether it is its
    /// session's own agent process. One that has not exec'd since its fork
    /// is in its parent's session, as at a fork, and is the agent's own if
    /// its parent is; with no session to share (its parent exited, say), it
    /// is judged by its image, as one that has exec'd is.
    ///
    /// The table holds no image a process had before, so for one that has
    /// exec'd its parent stands for the image it replaced: it is the agent's
    /// own if its parent is and it runs the agent's script. A known limit:
    /// a process a shell forked from the agent and then replaced with the
    /// agent's script, already running when `guardd` started, counts as
    /// the agent's own, where live tracking would have seen the shell. A
    /// session cannot restart `guardd` to bring this about: R-008 refuses
    /// its launchctl and its signals to `guardd`, and `guardd`'s worker makes
    /// no filesystem call on a path a session chose except through helpers
    /// it waits for only until a deadline, and none at all on a volume that
    /// is not local, so a session cannot hold the worker to the stuck limit
    /// at which `guardd` exits. Unverified on a running kernel.
    ///
    /// Its mark ([`Handler`]) comes the same way: one that has not exec'd
    /// copies its parent's, and for one that has, its parent's mark stands
    /// for the image it replaced, so the shell a marked `sshd-session`'s
    /// fork ran before `guardd` started is in a session, as it would have
    /// been seen live. A copy of a handler's judged image that runs as an
    /// account other than root, sshd-session's process for a login, is its
    /// login's root.
    fn running_tag(
        &self,
        r: &Running,
        inherited: Option<AgentTag>,
        parent_own: bool,
        parent: Option<ProcessToken>,
        parent_mark: Option<Mark>,
    ) -> (Option<AgentTag>, bool, Option<Mark>) {
        if !r.exec && inherited.is_some() {
            return (inherited, parent_own, None);
        }
        if !r.exec && let Some(m) = parent_mark {
            if m.judged && r.token.users.euid != 0 {
                let session = format!("{}.{}", r.token.key.pid, r.token.key.generation);
                return (Some(AgentTag { kind: m.kind, session, root_token: r.token, outer: None }), false, None);
            }
            return (None, false, Some(Mark { listed: false, ..m }));
        }
        let e = Exec {
            token: r.token,
            prior_token: None,
            parent_token: parent,
            path: &r.path,
            signing_id: r.signing_id.as_deref(),
            team_id: r.team_id.as_deref(),
            npm_lifecycle_event: r.npm_lifecycle_event.as_deref(),
            build_env: r.build_env.as_deref(),
            script: r.script.as_deref(),
            real_script: r.real_script.as_deref(),
            dyld_env: r.dyld_env,
            platform: r.platform,
            file: r.file,
        };
        let m = self.matched(&e);
        let (tag, marked) = self.start(inherited, parent_mark, m, r.token, r.account, r.dyld_env);
        // A handler's judged image found running as an account, as Linux
        // reads it apart from its token: sshd's process for a login, its
        // login's root, as its change of account would have made it.
        if let (None, Some(mk), Some(Account::User(_))) = (&tag, marked, r.account)
            && mk.judged
        {
            let session = format!("{}.{}", r.token.key.pid, r.token.key.generation);
            return (Some(AgentTag { kind: mk.kind, session, root_token: r.token, outer: None }), false, None);
        }
        let own = self.owned(tag.as_ref(), r.token, m, parent_own);
        (tag, own, marked)
    }

    /// Whether an image, with the tag it got and the rules it matched, is
    /// its session's own agent process, given whether the image it replaced
    /// was. A session's root is, if a script agent's rule of its kind
    /// started it; any other image is only if the one it replaced was and
    /// it runs the agent's script by its real path.
    fn owned(&self, tag: Option<&AgentTag>, token: ProcessToken, m: Matched, prior_own: bool) -> bool {
        match tag {
            // The whole token, users too, as the tag was made from it.
            Some(t) if t.root_token == token => m.script_agent == Some(t.kind),
            Some(t) => prior_own && m.runs == Some(t.kind),
            None => false,
        }
    }

    fn mark(&mut self, image: ProcessKey, own: bool) {
        if own {
            self.own.insert(image);
        } else {
            self.own.remove(&image);
        }
    }

    fn mark_dyld(&mut self, image: ProcessKey, dyld: bool) {
        if dyld {
            self.dyld.insert(image);
        } else {
            self.dyld.remove(&image);
        }
    }

    /// Whether `image`'s own, current program is [`Tracker::cli_path`]'s.
    fn is_cli_path(&self, path: &str) -> bool {
        self.cli_path.as_deref() == Some(path)
    }

    fn mark_cli(&mut self, image: ProcessKey, cli: bool) {
        if cli {
            self.cli.insert(image);
        } else {
            self.cli.remove(&image);
        }
    }

    /// Records that `image` became a session's own root by an exec whose
    /// own parent was itself running [`Tracker::cli_path`]'s image, and
    /// not itself carrying a `DYLD_` variable, at that moment (the caller works
    /// both out before calling this); and `seeded`, that it became one only
    /// because the seed rebuilt it, never from an exec watched live.
    ///
    /// `parent_cli`'s own record is insert-only, kept once and
    /// permanently however this is called again for the same `image`, by
    /// deliberate design (the doc comment on [`Tracker::cli_rooted`]
    /// explains why). `seeded`'s is not: it is cleared as well as set, so
    /// that a call with `seeded: false` corrects one with `seeded: true`
    /// for the very same image. This is needed, and safe, only because of one
    /// narrow, repeatable shape: a root watched live in the window before the
    /// first seed ever runs is queued for replay the same as any other change
    /// (`Tracker::keep`), and the seed's own table scan, run first
    /// against `procs` just cleared, reads that same still-running image
    /// as a fresh discovery and marks it seeded (`true`) before the
    /// queued change is replayed right after and marks it live
    /// (`false`); the replay's call, always the later of the (at most)
    /// two `mark_root` calls a single image can ever earn for this
    /// reason, must be the one that decides the final answer, since it
    /// alone reflects what this tracker actually watched happen.
    /// Outside that window `mark_root` is called at most once per image
    /// in the first place (the caller only ever reaches it at the exact
    /// moment an exec makes a fresh root, which happens once per image),
    /// so this never lets a later, less informed call overwrite a
    /// correct earlier one.
    fn mark_root(&mut self, image: ProcessKey, parent_cli: bool, seeded: bool) {
        if parent_cli {
            self.cli_rooted.insert(image);
        }
        if seeded {
            self.seeded_roots.insert(image);
        } else {
            self.seeded_roots.remove(&image);
        }
    }

    fn set_mark(&mut self, image: ProcessKey, mark: Option<Mark>) {
        match mark {
            Some(m) => {
                self.marks.insert(image, m);
            }
            None => {
                self.marks.remove(&image);
            }
        }
    }

    /// An image's mark: as recorded, or as its exec still pending will
    /// make it.
    fn mark_of(&self, k: ProcessKey) -> Option<Mark> {
        match self.marks.get(&k) {
            Some(m) => Some(*m),
            None => self.pending.get(&k.pid).filter(|p| p.image == k).and_then(|p| p.mark),
        }
    }

    /// The mark a process marked `mk` hands over as it executes an image
    /// whose matches are `m` ([`Handler::chains`]): where `mk` is a handler's
    /// that chains, the mark of the first other handler of its kind that
    /// chains whose own code the image is. None for a listener's mark, a
    /// handler's that does not chain, or an image no such handler owns.
    fn handed_over(&self, mk: Mark, m: &Matched) -> Option<Mark> {
        let from = usize::from(mk.handler?);
        if !self.handlers.get(from).is_some_and(|h| h.chains) {
            return None;
        }
        let others = self
            .handlers
            .iter()
            .enumerate()
            .filter(|(i, h)| *i != from && h.chains && h.kind == mk.kind)
            .fold(0u64, |b, (i, _)| b | (1 << i));
        let own = m.own & others;
        (own != 0).then(|| {
            let h = own.trailing_zeros() as usize;
            Mark { kind: mk.kind, handler: Some(h as u8), listed: false, judged: m.judged & (1 << h) != 0, code: None, from: None, file: m.file }
        })
    }

    /// The handlers that mediate, one bit for each ([`Handler::mediates`]).
    fn mediators(&self) -> u64 {
        self.handlers.iter().enumerate().filter(|(_, h)| h.mediates).fold(0u64, |b, (i, _)| b | (1 << i))
    }

    /// The mark of the first handler whose own image `m` is by its path
    /// alone ([`Matcher::marks_by_path`]), for an unmarked process: a mark
    /// only makes what the process starts a root, so the file need not
    /// vouch for it. The same as its own code for every matcher but a packaged
    /// program's.
    fn handler_mark(&self, m: &Matched) -> Option<Mark> {
        (m.marks != 0).then(|| {
            // A mediator's first, whatever else names the path, so that the
            // strictest wins whatever the handlers' order.
            let mediating = m.marks & self.mediators();
            let h = if mediating != 0 { mediating } else { m.marks }.trailing_zeros() as usize;
            Mark { kind: self.handlers[h].kind, handler: Some(h as u8), listed: false, judged: m.judged & (1 << h) != 0, code: None, from: None, file: m.file }
        })
    }

    /// The session a marked image of a handler's [`Handler::judged`] code
    /// is the root of, once it runs as an account other than root: its own,
    /// named by its key. None for any other image, and for one that runs as
    /// root. Nothing is looked up while nothing is marked, as with every switch
    /// off.
    fn judged_as(&self, token: ProcessToken) -> Option<AgentTag> {
        if self.marks.is_empty() || token.users.euid == 0 {
            return None;
        }
        let m = self.marks.get(&token.key).filter(|m| m.judged)?;
        Some(AgentTag {
            kind: m.kind,
            session: format!("{}.{}", token.key.pid, token.key.generation),
            root_token: token,
            outer: None,
        })
    }

    /// Record the image `token` names as the root of the session
    /// [`Tracker::judged_as`] gives it, if it gives one and the image is in
    /// no session: its mark goes, and its forks from now on are in its
    /// session.
    fn promote(&mut self, token: ProcessToken) {
        if let Some(tag) = self.judged_as(token)
            && matches!(self.procs.get(&token.key), Some(None))
        {
            self.track(token.key, Some(tag));
            self.marks.remove(&token.key);
        }
    }

    /// Whether the image is marked as one whose children are roots of a
    /// kind of their own, and which: a handler's own image, a fork of one
    /// still running it, or a listener the listing found. None for an image
    /// in a session, or one not recorded.
    pub fn marked(&self, image: ProcessKey) -> Option<AgentKind> {
        self.mark_of(image).map(|m| m.kind)
    }

    /// The listing's set of listeners: each image in `keys` that lineage
    /// has recorded in no session, and that no handler marks already, is
    /// marked with `kind`, so that what it executes starts a session of
    /// that kind, and a fork of it keeps the mark while it runs the same
    /// image. A listing only ever adds marks: a listener keeps its mark for the
    /// life of its image, until it exits or executes another program, whatever
    /// a later listing finds, so that one which stops listening, or a listing
    /// cut short by its deadline, unmarks nothing. Nothing is marked before the
    /// seed, whose rebuild would forget it; the next listing marks it.
    /// Returns how many listeners are marked now.
    pub fn set_listeners(&mut self, kind: AgentKind, listeners: &[Listener]) -> usize {
        if !matches!(self.seed, Seed::Done) {
            return 0;
        }
        for l in listeners {
            if matches!(self.procs.get(&l.key), Some(None)) && !self.marks.contains_key(&l.key) {
                let code = self.print(&l.path, l.signing_id.as_deref(), l.team_id.as_deref(), l.platform, l.script.as_deref(), l.file);
                self.marks.insert(l.key, Mark { kind, handler: None, listed: true, judged: false, code: Some(code), from: Some(l.key), file: None });
                self.listening = true;
            }
        }
        self.marks.values().filter(|m| m.listed).count()
    }

    /// Take away the mark a listing gave the image `key` ([`Tracker::set_listeners`]),
    /// for a listener marked until it could be judged, as Linux marks a system
    /// unit's program whose package it has not read yet, which a listing then
    /// finds to be one never marked; and with it every copy its forks took
    /// meanwhile, their own code run again included, so that a prefork
    /// server's workers are not left marked. A handler's mark and one already
    /// gone are left. What it started meanwhile stays in the sessions it
    /// started. Gives whether a mark was taken.
    pub fn unmark_listener(&mut self, key: ProcessKey) -> bool {
        let Some(mark) = self.marks.get(&key).copied().filter(|m| m.listed && m.handler.is_none()) else { return false };
        // By the image the listing marked, which an own-code exec of the
        // listener keeps, so that one that ran itself again is unmarked by
        // its new image with every copy.
        match mark.from {
            Some(origin) => self.marks.retain(|_, m| m.handler.is_some() || m.from != Some(origin)),
            None => {
                self.marks.remove(&key);
            }
        }
        true
    }

    /// The file the packaged program at `path` names now, by device and
    /// inode, as the platform read and checked it ([`Matcher::Packaged`]),
    /// as after an upgrade put another file there: each handler's image
    /// named by that path is matched by this file from now on. Marks made
    /// already are kept. Gives whether any image was named by `path`.
    pub fn refile(&mut self, path: &str, file: FileId) -> bool {
        let mut named = false;
        for h in &mut self.handlers {
            for m in h.own.iter_mut().chain(h.children.iter_mut()).chain(h.judged.iter_mut()) {
                if let Matcher::Packaged { path: p, file: f } = m
                    && p == path
                {
                    *f = Some(file);
                    named = true;
                }
            }
        }
        named
    }

    /// Keep a change for the seed, until there are too many.
    fn keep(&mut self, c: Change) {
        if let Seed::Waiting(kept) = &mut self.seed {
            if kept.len() < MAX_KEPT {
                kept.push(c);
            } else {
                self.seed = Seed::Overflowed;
            }
        }
    }

    fn apply(&mut self, c: &Change) {
        match c {
            Change::Fork { child, parent } => {
                self.fork(*child, *parent);
            }
            Change::AuthExec(img) => {
                self.auth_exec(img);
            }
            Change::Exec(img) => {
                self.exec(img);
            }
            Change::Exit(image) => self.exit(*image),
            Change::Account { token, account } => {
                self.account(*token, *account);
            }
        }
    }

    fn image(&self, e: &Exec<'_>) -> Image {
        Image {
            token: e.token,
            prior: e.prior_token.map(|t| t.key),
            parent: e.parent_token.map(|t| t.key),
            matched: self.matched(e),
            dyld_env: e.dyld_env,
            account: None,
            cli: self.is_cli_path(e.path),
        }
    }

    fn matched(&self, e: &Exec<'_>) -> Matched {
        let script_rule = |s: Option<&str>| {
            s.and_then(|s| {
                self.rules
                    .iter()
                    .find(|r| matches!(&r.matcher, Matcher::Script(p) if script_matches(s, p)))
                    .map(|r| r.kind)
            })
        };
        let program_rule = self
            .rules
            .iter()
            .find(|r| known_by_program(r.kind) && matches!(r.matcher, Matcher::Path(_) | Matcher::FileName(_)) && r.matcher.matches(e))
            .map(|r| r.kind);
        let bits = |pick: &dyn Fn(&Handler) -> &[Matcher]| {
            self.handlers
                .iter()
                .enumerate()
                .filter(|(_, h)| pick(h).iter().any(|m| m.matches(e)))
                .fold(0u64, |b, (i, _)| b | (1 << i))
        };
        Matched {
            any: self.rules.iter().position(|r| r.matcher.matches(e)),
            script: self.rules.iter().position(|r| r.kind.profile().nests && r.matcher.matches(e)),
            script_agent: script_rule(e.script).or_else(|| script_rule(e.real_script)).or(program_rule),
            runs: script_rule(e.real_script).or(program_rule),
            own: bits(&|h| &h.own),
            child: bits(&|h| &h.children),
            judged: bits(&|h| &h.judged),
            marks: self.handlers.iter().enumerate().filter(|(_, h)| h.own.iter().any(|m| m.marks_by_path(e))).fold(0u64, |b, (i, _)| b | (1 << i)),
            file: e.file,
            code: self.listening.then(|| self.print(e.path, e.signing_id, e.team_id, e.platform, e.script, e.file)),
        }
    }

    /// A process image's tag: as recorded, or as its exec still pending
    /// will make it. None if the image is unknown, and Some(None) if it is
    /// known to be in no session.
    fn lookup(&self, k: ProcessKey) -> Option<Option<AgentTag>> {
        self.procs.get(&k).cloned().or_else(|| {
            self.pending
                .get(&k.pid)
                .filter(|p| p.image == k)
                .map(|p| p.tag.clone())
        })
    }

    /// Record a fork: the child carries its parent's tag, if the parent is
    /// known. Recording children at fork, not only at exec, keeps their tag
    /// when the parent exits before the child does anything. Takes the
    /// tokens a fork event, or a record of one, holds; only their keys are
    /// read.
    pub fn on_fork(&mut self, child: ProcessToken, parent: ProcessToken) -> Option<AgentTag> {
        let child = child.key;
        self.keep(Change::Fork { child, parent });
        self.fork(child, parent)
    }

    fn fork(&mut self, child: ProcessKey, parent: ProcessToken) -> Option<AgentTag> {
        // A login's own sshd process forking as the account is its login's
        // root from now on, and the child is in its session.
        self.promote(parent);
        let parent = parent.key;
        // A fork copies its parent's image, and with it any code a `DYLD_`
        // variable loaded into it, and its mark, as the same image.
        let found = self.lookup(child).is_some();
        let nothing_known = self.lookup(parent).is_none() || self.is_unplaced(parent);
        let (tag, own, dyld, marked) = match self.lookup(parent).filter(|_| !(nothing_known && found)) {
            Some(tag) => {
                let marked = self.mark_of(parent).map(|m| Mark { listed: false, ..m });
                (tag, self.own.contains(&parent), self.started_with_dyld(parent), marked)
            }
            // An unknown parent, or one recorded with nothing known, tells
            // nothing, so a child the seed found keeps its tag.
            None => (self.lookup(child).flatten(), self.own.contains(&child), self.dyld.contains(&child), self.marks.get(&child).copied()),
        };
        let (tag, marked) = self.as_adopted(child, (tag, marked));
        if nothing_known && !found {
            self.unplaced.insert(child);
        }
        self.track(child, tag.clone());
        self.mark(child, own);
        self.mark_dyld(child, dyld);
        self.set_mark(child, marked);
        if self.unproven(parent) {
            self.unproven.insert(child);
        }
        tag
    }

    /// An exec asked for (AUTH_EXEC): the new image's tag, noting it only as
    /// pending, since the exec may still be refused and the process carry on
    /// as it was. [`Tracker::on_exec`] commits it once the exec happens. An
    /// earlier exec of the process that this one shows happened, its notice
    /// lost, is committed first.
    pub fn on_auth_exec(&mut self, e: &Exec<'_>) -> Option<AgentTag> {
        let img = self.image(e);
        self.keep(Change::AuthExec(img));
        self.auth_exec(&img)
    }

    /// The image `img` replaces, `prior`, is running, so an exec to it that is
    /// still pending happened and its notice was lost. It is committed now, as
    /// the notice would have, before `img` takes its place: known only as
    /// pending, it would be gone with its session. The request does not say
    /// whether it is its session's own agent or Guard's CLI, so it is not taken
    /// for either. A notice only late, not lost, would then be applied to an
    /// image already gone: this needs a process's events in their order.
    fn settle(&mut self, img: &Image) {
        let Some(prior) = img.prior.filter(|p| *p != img.token.key) else { return };
        let Some(p) = self.pending.remove(&prior.pid) else { return };
        if p.image != prior {
            self.pending.insert(prior.pid, p);
            return;
        }
        if let Some(before) = p.prior.filter(|b| *b != prior) {
            self.replaced(before, prior);
        }
        self.track(prior, p.tag);
        self.mark(prior, false);
        self.mark_dyld(prior, p.dyld_env);
        self.set_mark(prior, p.mark);
        if p.unplaced {
            self.unplaced.insert(prior);
        }
    }

    /// Whether the image `k` is recorded in no session only because nothing it
    /// came from is known: what forked it, or the image it replaced and its
    /// parent, was never recorded.
    pub fn is_unplaced(&self, k: ProcessKey) -> bool {
        let noted = self.unplaced.contains(&k) || self.pending.get(&k.pid).is_some_and(|p| p.image == k && p.unplaced);
        noted && matches!(self.lookup(k), Some(None))
    }

    /// Whether neither the image `img` replaces nor its parent tells where it
    /// belongs: each is unknown, or was recorded with nothing known.
    fn comes_from_nothing_known(&self, img: &Image) -> bool {
        [img.prior, img.parent].into_iter().flatten().all(|k| self.lookup(k).is_none() || self.is_unplaced(k))
    }

    /// `prior` ran `image` and is gone.
    fn replaced(&mut self, prior: ProcessKey, image: ProcessKey) {
        self.depart(prior);
        self.procs.remove(&prior);
        self.own.remove(&prior);
        self.dyld.remove(&prior);
        self.marks.remove(&prior);
        self.cli.remove(&prior);
        self.adopted.remove(&prior);
        self.unplaced.remove(&prior);
        // The same process, whatever it runs now.
        if self.unproven.remove(&prior) {
            self.unproven.insert(image);
        }
    }

    fn auth_exec(&mut self, img: &Image) -> Option<AgentTag> {
        self.settle(img);
        let (tag, mark) = self.tag_for(img);
        let unplaced = self.comes_from_nothing_known(img) && self.lookup(img.token.key).is_none();
        self.pending.insert(
            img.token.key.pid,
            PendingExec {
                image: img.token.key,
                prior: img.prior,
                tag: tag.clone(),
                dyld_env: img.dyld_env,
                mark,
                unplaced,
            },
        );
        tag
    }

    /// An exec that happened (NOTIFY_EXEC, or a decision log replayed): the
    /// new image replaces the old one, and its tag is returned. If the exec
    /// was seen as pending, it keeps the tag it was given then. Whether the
    /// new image is its session's own agent process is decided here, at the
    /// commit, from [`Exec::real_script`]: only later events ask it.
    /// The root rule of `kind` that `e` matches first: the rule a session
    /// of that kind started by `e` was made by, since a session takes the
    /// first rule its root matches, so a caller can carry which of a kind's
    /// rules made it, as Linux's network layer carries a build script's
    /// flavour.
    pub fn rule_for(&self, kind: AgentKind, e: &Exec<'_>) -> Option<&Matcher> {
        self.rules.iter().find(|r| r.kind == kind && r.matcher.matches(e)).map(|r| &r.matcher)
    }

    pub fn on_exec(&mut self, e: &Exec<'_>) -> Option<AgentTag> {
        self.on_exec_as(e, None)
    }

    /// As [`Tracker::on_exec`], with who the process runs as, where the
    /// platform reads it apart from its token ([`Account`]), as Linux does
    /// for an exec by a handler's marked process: one of the handler's
    /// judged images, sshd's, running as root in no login, is sshd's own
    /// work, PAM's among it, so what it executes starts no session and is
    /// no longer marked; running as an account, or as root in a login as
    /// root, it starts one, as any marked process's exec does.
    pub fn on_exec_as(&mut self, e: &Exec<'_>, account: Option<Account>) -> Option<AgentTag> {
        let img = Image { account, ..self.image(e) };
        self.keep(Change::Exec(img));
        self.exec(&img)
    }

    /// A change of who the image `token` names runs as, which the platform
    /// reports apart from its tokens, as Linux's connector does for a change
    /// of user IDs: Linux reports one only where the real and the effective
    /// user both change to an account, since sshd's monitor changes its
    /// effective user alone, and back, while it stays root. A handler's
    /// judged image, marked and in no session, that now runs as an account
    /// other than root is its login's root from here on: sshd's process for
    /// the login, which serves its channels and its `internal-sftp` in its
    /// own code. Its forks are in its session. Gives the new session's tag if
    /// this made one. With no handler, nothing is kept or changed.
    pub fn on_account(&mut self, token: ProcessToken, account: Account) -> Option<AgentTag> {
        if self.handlers.is_empty() {
            return None;
        }
        self.keep(Change::Account { token, account });
        self.account(token, account)
    }

    fn account(&mut self, token: ProcessToken, account: Account) -> Option<AgentTag> {
        if !matches!(account, Account::User(_)) || !matches!(self.procs.get(&token.key), Some(None)) {
            return None;
        }
        let m = self.marks.get(&token.key).filter(|m| m.judged)?;
        let tag = AgentTag { kind: m.kind, session: format!("{}.{}", token.key.pid, token.key.generation), root_token: token, outer: None };
        self.track(token.key, Some(tag.clone()));
        self.marks.remove(&token.key);
        Some(tag)
    }

    fn exec(&mut self, img: &Image) -> Option<AgentTag> {
        let image = img.token.key;
        self.settle(img);
        let recorded = self.procs.contains_key(&image);
        let (tag, mark, unplaced) = match self.pending.remove(&image.pid) {
            Some(p) if p.image == image => (p.tag, p.mark, p.unplaced && !recorded),
            _ => {
                let (tag, mark) = self.tag_for(img);
                (tag, mark, !recorded && self.comes_from_nothing_known(img))
            }
        };
        let prior = img.prior.filter(|p| *p != image);
        let own = match prior.filter(|p| self.procs.contains_key(p) && !(recorded && self.is_unplaced(*p))) {
            Some(p) => self.owned(tag.as_ref(), img.token, img.matched, self.own.contains(&p)),
            // The image it replaced is unknown, or was recorded with nothing
            // known: one the seed or an earlier commit already recorded keeps
            // what it was found to be.
            None if self.procs.contains_key(&image) => self.own.contains(&image),
            None => self.owned(tag.as_ref(), img.token, img.matched, false),
        };
        if let Some(prior) = prior {
            self.replaced(prior, image);
        }
        self.track(image, tag.clone());
        self.mark(image, own);
        // The new image is judged by its own environment and path alone,
        // so what the image it replaced was started with goes.
        self.mark_dyld(image, img.dyld_env);
        self.mark_cli(image, img.cli);
        self.set_mark(image, mark);
        if unplaced {
            self.unplaced.insert(image);
        }
        // A brand-new session root, this exec its own: never the seed's,
        // so `root_seeded` must not hold it; its own parent's current
        // image, read fresh here, decides `root_called_by_cli`. The parent's
        // own `DYLD_` state is read the same way `started_with_dyld` reads it
        // for the probe's own actor, but against the PARENT's key, not the
        // probe's: a parent running Guard's own CLI image that was itself
        // started with a `DYLD_` variable is not trusted as Guard's CLI
        // for this purpose, since code injected into it could have exec'd
        // the probe as its own, unwatched-by-anything-else child (defence in
        // depth alongside `guard` carrying the hardened runtime too).
        if let Some(t) = &tag
            && t.root_token.key == image
        {
            let parent_cli = img.parent.is_some_and(|p| self.cli.contains(&p) && !self.dyld.contains(&p));
            self.mark_root(image, parent_cli, false);
        }
        tag
    }

    /// The new image's tag and mark, from what is recorded now. If neither
    /// its prior image nor its parent tells where it belongs, but the image
    /// itself is known, from the seed, it keeps the tag and mark it has; where
    /// one was recorded with nothing known, only if that puts it in a session.
    /// The mark it inherits is the prior image's, the one that called exec, or,
    /// where that is not known, its parent's.
    fn tag_for(&self, img: &Image) -> (Option<AgentTag>, Option<Mark>) {
        let known = |k: Option<ProcessKey>| k.and_then(|k| self.lookup(k));
        let (prior, parent) = (known(img.prior), known(img.parent));
        if self.comes_from_nothing_known(img)
            && let Some(tag) = self.lookup(img.token.key)
            && (tag.is_some() || prior.is_none() && parent.is_none())
        {
            return (tag, self.mark_of(img.token.key));
        }
        let mark = match prior {
            Some(_) => img.prior.and_then(|k| self.mark_of(k)),
            None => img.parent.and_then(|k| self.mark_of(k)),
        };
        let new = self.start(prior.flatten().or(parent.flatten()), mark, img.matched, img.token, img.account, img.dyld_env);
        self.as_adopted(img.token.key, new)
    }

    /// The tag and mark an event gives `image`; where the seed adopted it, held
    /// in the login. One the event puts outside every session, or in the same
    /// one inside no other, gets the tag the seed gave it. One it puts in
    /// another, or knows a nearer session around, such as the agent's a
    /// detached script was started in, keeps those with the login beyond them.
    fn as_adopted(&self, image: ProcessKey, (tag, mark): (Option<AgentTag>, Option<Mark>)) -> (Option<AgentTag>, Option<Mark>) {
        let Some((adopted, login)) = self.adopted.get(&image) else { return (tag, mark) };
        let Some(mut tag) = tag.filter(|t| t.session != adopted.session || t.outer.is_some()) else { return (Some(adopted.clone()), None) };
        if !tag.kind.profile().asking_refused && tag.outside_above().is_none() {
            match &mut tag.outer {
                Some(o) => o.outside = Some(login.kind),
                None => tag.outer = Some(Outer { kind: login.kind, session: login.session.clone(), outside: login.outside_above() }),
            }
        }
        (Some(tag), mark)
    }

    /// The tag an image gets from the tag it inherits and the rules it
    /// matched.
    ///
    /// Order matters: an inherited tag wins over a root rule, so an agent
    /// started inside another agent's session stays in the outer session,
    /// and so does a script started inside a script's. The one exception is
    /// a script started inside an agent's session, such as an install
    /// script run by `npm install` from Claude Code's Bash tool: it starts
    /// a script session of its own, which remembers the agent's, so that it
    /// never borrows an exception or pause the agent's session has. Which
    /// kinds start a session inside another is their profile's to say
    /// (`model::Profile::nests`), and so is whether an agent's root inside a
    /// session starts one of its own (`model::Profile::roots_start_sessions`,
    /// a remote login's).
    ///
    /// Outside any session, an image the process that called exec was
    /// marked to ([`Handler`]) is judged by that mark: one of the handler's
    /// own images keeps it, one of its children is in no session, and
    /// anything else starts a session of the mark's kind, a script's root
    /// and an agent's among them, where that kind is code from outside, as
    /// every mark's is; for a kind that is not, a script's root would start a
    /// script's session, as anywhere, and an agent's one of its own where that
    /// kind lets it; but a handler's judged image that the platform says runs
    /// as root in no login, or as a helper's account ([`Account::Root`],
    /// [`Account::Helper`]), is the handler's own work, so what it
    /// executes starts none and is not marked. An unmarked image that is a
    /// handler's own is marked. Also the mark the new image carries, which
    /// only an untagged one does.
    fn start(&self, inherited: Option<AgentTag>, mark: Option<Mark>, m: Matched, token: ProcessToken, account: Option<Account>, loader: bool) -> (Option<AgentTag>, Option<Mark>) {
        // Made only when a session starts, not on every exec.
        let name = || format!("{}.{}", token.key.pid, token.key.generation);
        let session = |rule: usize, outer: Option<Outer>| AgentTag {
            kind: self.rules[rule].kind,
            session: name(),
            root_token: token,
            outer,
        };
        let tag = match inherited {
            Some(agent) if !agent.kind.profile().nests => match m.script {
                // Keeping the session of code from outside the agent's is
                // inside, if any, so that the script is held by the
                // stricter of that one's profile too.
                Some(rule) => Some(session(
                    rule,
                    Some(Outer {
                        kind: agent.kind,
                        outside: agent.outside_above(),
                        session: agent.session,
                    }),
                )),
                // An agent's root, or the probe's, inside a remote login: a
                // session of its own, with the login as its outer session,
                // so that it is held by the stricter of the two profiles
                // (`model::AgentTag::profile`).
                None => match m.any {
                    Some(rule) if agent.kind.profile().roots_start_sessions => Some(session(
                        rule,
                        Some(Outer {
                            kind: agent.kind,
                            outside: agent.outside_above(),
                            session: agent.session,
                        }),
                    )),
                    _ => Some(agent),
                },
            },
            Some(script) => Some(script),
            None => match mark {
                Some(mk) => {
                    let bit = mk.handler.map_or(0, |h| 1u64 << h);
                    let handler = mk.handler.and_then(|h| self.handlers.get(usize::from(h)));
                    let chains = handler.is_some_and(|h| h.chains);
                    // What follows holds a process out of every session.
                    // Below a mediator, whose caller chooses what it runs,
                    // none of it holds; below a handler that chains, only
                    // for an exec with none of the loader's variables, which
                    // would put code of the caller's choosing in the process.
                    // Nor where the image is a mediator's too, whatever
                    // else names its path, the strictest winning; nor for an
                    // exec with a script's marker, which is a root of the
                    // mark's kind before any exception, as with the switch off
                    // it is a script's session.
                    let mediated = (m.own | m.marks) & self.mediators() != 0;
                    let held = !handler.is_some_and(|h| h.mediates) && !mediated && !(chains && loader) && m.script.is_none();
                    // Its own image, or a child on its list: in no session,
                    // and still marked, so what either runs that is neither
                    // is a root. For a handler that chains, the very file its
                    // process runs, run again, is its own too, whatever its
                    // path names now.
                    let again = chains && m.marks & bit != 0 && m.file.is_some() && m.file == mk.file;
                    if held && ((m.own | m.child) & bit != 0 || again) {
                        return (None, Some(Mark { listed: false, judged: m.judged & bit != 0, file: m.file.or(mk.file), ..mk }));
                    }
                    // Another handler's own image, run by a handler that
                    // chains, where that one chains too and is of its kind:
                    // no session, and that handler's mark.
                    if held && let Some(other) = self.handed_over(mk, &m) {
                        return (None, Some(other));
                    }
                    // A listener's own code, the same; the listener's own image
                    // run again stays the one the listing marked, a fork's copy
                    // stays a copy.
                    if m.script.is_none()
                        && let (Some(own), Some(code)) = (mk.code, m.code)
                        && own.owns(code)
                    {
                        return (None, Some(mk));
                    }
                    // sshd's process as root in no login, as Linux says:
                    // what PAM runs for the monitor before the login's own
                    // process exists is sshd's work, not the login's.
                    if mk.judged && matches!(account, Some(Account::Root | Account::Helper)) {
                        return (None, None);
                    }
                    // Below a mark of code from outside, a content handler's,
                    // a login's or a listener's, the root is a session of the
                    // mark's kind whatever rules it matches, so that nothing
                    // that becomes such a root is held more loosely than that
                    // kind's profile however it is named: a script's marker in
                    // its environment, or a build script's name, which the
                    // remote party may choose, would else start a script's
                    // session with no outer one, held by a package's profile,
                    // and an agent's root a session of its own with none.
                    // What it then runs nests inside it.
                    let outside = mk.kind.profile().asking_refused;
                    match m.script.or(m.any.filter(|_| mk.kind.profile().roots_start_sessions)).filter(|_| !outside) {
                        Some(rule) => Some(session(rule, None)),
                        None => Some(AgentTag { kind: mk.kind, session: name(), root_token: token, outer: None }),
                    }
                }
                None => match m.any {
                    Some(rule) => Some(session(rule, None)),
                    None => return (None, self.handler_mark(&m)),
                },
            },
        };
        (tag, None)
    }

    /// Open a session at a process image the caller names, rather than at
    /// an exec a root rule matched: as `guardd-linux` does when
    /// `guard-session` asks it to over its control socket. The image
    /// becomes the session's root, named `session`, and each of
    /// `members`, the images already below it that are in no session, joins
    /// it; from then on its forks inherit it and its execs keep it, as any
    /// session's do, so a script started inside it still starts a session of
    /// its own when `kind` does not nest. Only an image already recorded and
    /// in no session may be opened, and only once the seed has been given,
    /// since no open is kept for one.
    pub fn open(&mut self, root: ProcessToken, kind: AgentKind, session: String, members: &[ProcessKey]) -> Result<AgentTag, OpenRefused> {
        if !matches!(self.seed, Seed::Done) {
            return Err(OpenRefused::NotSeeded);
        }
        match self.lookup(root.key) {
            None => return Err(OpenRefused::Unknown),
            Some(Some(_)) => return Err(OpenRefused::InSession),
            Some(None) => {}
        }
        if self.pending.contains_key(&root.key.pid) {
            return Err(OpenRefused::ExecPending);
        }
        let tag = AgentTag { kind, session, root_token: root, outer: None };
        self.track(root.key, Some(tag.clone()));
        self.own.remove(&root.key);
        self.marks.remove(&root.key);
        for m in members {
            if let Some(None) = self.procs.get(m) {
                self.track(*m, Some(tag.clone()));
            }
        }
        Ok(tag)
    }

    /// Give a recorded image the session `tag`, or none, as a platform does
    /// that learns by other means which session it is in: the Linux daemon,
    /// of a child the connector reported as another process's. It is no
    /// session's own agent process after. Gives whether the image is
    /// recorded; one that is not is left unknown.
    pub fn retag(&mut self, image: ProcessKey, tag: Option<AgentTag>) -> bool {
        if !self.procs.contains_key(&image) {
            return false;
        }
        self.track(image, tag);
        self.own.remove(&image);
        true
    }

    /// A process ended. Its pending exec, if any, ends with it; if that exec
    /// had happened unseen, the image it replaced goes too. Gives the tag of
    /// the session that ends with it, where it was the session's last.
    pub fn on_exit(&mut self, image: ProcessKey) -> Option<AgentTag> {
        let tag = self.lookup(image).flatten();
        self.keep(Change::Exit(image));
        self.exit(image);
        tag.filter(|t| self.session_tag(&t.session).is_none())
    }

    fn exit(&mut self, image: ProcessKey) {
        self.depart(image);
        if let Some(prior) = self.pending.get(&image.pid).filter(|p| p.image == image).and_then(|p| p.prior) {
            self.depart(prior);
        }
        self.procs.remove(&image);
        self.own.remove(&image);
        self.dyld.remove(&image);
        self.unproven.remove(&image);
        self.adopted.remove(&image);
        self.unplaced.remove(&image);
        self.marks.remove(&image);
        self.cli.remove(&image);
        self.seeded_roots.remove(&image);
        self.cli_rooted.remove(&image);
        if let Some(p) = self.pending.remove(&image.pid)
            && p.image == image
            && let Some(prior) = p.prior
        {
            self.procs.remove(&prior);
            self.own.remove(&prior);
            self.dyld.remove(&prior);
            self.unproven.remove(&prior);
            self.adopted.remove(&prior);
            self.unplaced.remove(&prior);
            self.marks.remove(&prior);
            self.cli.remove(&prior);
            self.seeded_roots.remove(&prior);
            self.cli_rooted.remove(&prior);
        }
    }

    /// The tag for a process seen in some other event, such as an open.
    /// Falls back to its parent when the process itself was never recorded,
    /// for example because it started before the client did. Takes the
    /// tokens an event, or its record, holds; only their keys are read.
    ///
    /// A process in no session that is a handler's judged image running as
    /// an account other than root, sshd-session's process for a login, is in
    /// its login's session though no fork has recorded it so yet, so that a
    /// login that only forwards is judged as one.
    pub fn attribute(&self, token: ProcessToken, parent: Option<ProcessToken>) -> Option<AgentTag> {
        match self.lookup(token.key) {
            Some(Some(tag)) => Some(tag),
            Some(None) => self.judged_as(token),
            None => parent.and_then(|p| match self.lookup(p.key) {
                Some(None) => self.judged_as(p),
                tag => tag.flatten(),
            }),
        }
    }

    /// As [`Tracker::attribute`], for a question that can arrive after the
    /// image it names is gone, as a network flow's does: an image in a
    /// session that an exec replaced or that ended is still found in that
    /// session for [`DEPARTED_GRACE`] after, by its own key, before its
    /// parent is asked. Waiting for the events to be applied would not find
    /// it, since applying them is what removes it. Says apart an image
    /// recorded in no session from one never recorded, and either from one
    /// that may have been a departed image forgotten for room.
    pub fn attribute_recent(&self, token: ProcessToken, parent: Option<ProcessToken>, now: std::time::Instant) -> Recent {
        let judged = |t: ProcessToken| self.judged_as(t).map_or(Recent::Outside, Recent::Session);
        match self.lookup(token.key) {
            Some(Some(tag)) => return Recent::Session(tag),
            Some(None) => return judged(token),
            None => {}
        }
        if let Some(d) = self.departed.found(token.key, now) {
            return match (&d.tag, d.judged) {
                (Some(tag), _) => Recent::Session(tag.clone()),
                (None, Some(kind)) if token.users.euid != 0 => Recent::Session(AgentTag {
                    kind,
                    session: format!("{}.{}", token.key.pid, token.key.generation),
                    root_token: token,
                    outer: None,
                }),
                (None, _) => Recent::Outside,
            };
        }
        if let Some(p) = parent {
            match self.lookup(p.key) {
                Some(Some(tag)) => return Recent::Session(tag),
                Some(None) => return judged(p),
                None => {}
            }
        }
        if self.departed.crowded(now) { Recent::Doubt } else { Recent::Unknown }
    }

    /// Note the image `key`, about to be removed, as departed, if it is in a
    /// session or is a handler's judged image ([`Tracker::attribute_recent`]).
    fn depart(&mut self, key: ProcessKey) {
        let tag = self.lookup(key).flatten();
        let judged = if tag.is_none() { self.mark_of(key).filter(|m| m.judged).map(|m| m.kind) } else { None };
        if tag.is_some() || judged.is_some() {
            self.departed.note(key, tag, judged, std::time::Instant::now());
        }
    }

    /// Whether the processes already running have been given
    /// ([`Tracker::seed`]); until then every one is unknown.
    pub fn is_seeded(&self) -> bool {
        matches!(self.seed, Seed::Done)
    }

    /// When the seed was first given, or None before it. An image that
    /// executed or ended before then may never have been recorded, so
    /// nothing departed was kept for it.
    pub fn seeded_at(&self) -> Option<std::time::Instant> {
        self.seeded_at
    }

    /// Whether the process image is its session's own agent process, in a
    /// session an agent that is a script started (a [`Matcher::Script`]
    /// root), or one known by its program's name or place
    /// ([`known_by_program`]). Neither has a code identity, so this stands
    /// for one. The
    /// session's root is the agent's own; a fork copies its parent's
    /// own-ness; and an exec makes the new image the agent's own only if
    /// the image it replaced was, and the new image is the agent's program
    /// or runs its script: the file Endpoint Security names for a script run
    /// through its first line, or an interpreter's absolute script argument,
    /// each as its real path ([`Exec::real_script`]). Nothing else is: not a
    /// shell or any other program, and not what is exec'd from one, so
    /// nothing a tool in the session runs can pass for the agent. A process
    /// never recorded, and an image whose exec is still pending, is not.
    pub fn is_own(&self, image: ProcessKey) -> bool {
        self.own.contains(&image)
    }

    /// Whether the process image was started with one of
    /// [`LOADING_DYLD_VARIABLES`] in its environment, which can load other
    /// code into it, so that it stands as no credential's consumer
    /// (`policy::Code::dyld_env`). Each exec sets it from the new image's
    /// own environment, replacing what the image before it had; a fork
    /// copies its parent's, as the child runs a copy of the parent's
    /// image. An image whose exec is still pending is judged by the
    /// environment that exec carries. A process never recorded is not.
    pub fn started_with_dyld(&self, image: ProcessKey) -> bool {
        self.dyld.contains(&image) || self.pending.get(&image.pid).is_some_and(|p| p.image == image && p.dyld_env)
    }

    /// Whether the process image became a session's own root only because
    /// [`Tracker::seed`] rebuilt it from the process table already
    /// running, never from an exec this tracker watched live: a process
    /// reparented to launchd and orphaned across a `guardd` restart, say, is
    /// seen only this way, so a caller gating the probing tripwire's own
    /// exemption on a live root must refuse one this answers `true` for.
    /// Meaningful only for an image that is in fact some session's own root
    /// (its own `AgentTag::root_token`); for anything else this never having
    /// been recorded either way, it answers `false` vacuously.
    pub fn root_seeded(&self, image: ProcessKey) -> bool {
        self.seeded_roots.contains(&image)
    }

    /// Whether the process image became a session's own root by an exec,
    /// live or seeded, whose own parent, at that exact moment, was itself
    /// running Guard's own CLI image, [`Tracker::with_cli_path`]'s, and
    /// was not itself started with a `DYLD_` variable (against code injected
    /// into the parent's own copy of `guard`, which the kernel's own loader
    /// also refuses outright once `guard` carries the hardened runtime,
    /// `packaging/make-payload.sh`): recorded once, permanently, when the
    /// root's own tag was made, never re-read from the parent later, which may
    /// since have exited or exec'd again, so a session that kills its own
    /// launching `guard` the instant the probe forks cannot erase the evidence.
    /// `false` with no path set ([`Tracker::with_cli_path`] never called), as
    /// if Guard's CLI had never been seen, and for any image that is not in
    /// fact some session's own root.
    pub fn root_called_by_cli(&self, image: ProcessKey) -> bool {
        self.cli_rooted.contains(&image)
    }

    /// Whether the process image is recorded at all: its exec or fork was
    /// seen, or the seed read it, or its exec is pending. One that is not,
    /// as when the event that would have recorded it was let go with its
    /// queue full, may be attributed to its parent's session
    /// ([`Tracker::attribute`]) while nothing says how it was started, so
    /// [`Tracker::started_with_dyld`]'s answer for it says nothing either.
    pub fn recorded(&self, image: ProcessKey) -> bool {
        self.lookup(image).is_some()
    }

    /// What lineage records of the image `image` itself, as an applied fork
    /// or exec places it and as its pending exec will: None where it is not
    /// recorded, Some(None) where it is recorded in no session, and Some(Some)
    /// with its tag where it is in one. Unlike [`Tracker::attribute`] it asks
    /// no parent and no handler's mark.
    pub fn placed(&self, image: ProcessKey) -> Option<Option<AgentTag>> {
        self.lookup(image)
    }

    /// The session the image `image` is in, or was in when an exec replaced it
    /// or it ended, within [`DEPARTED_GRACE`] of `now`; otherwise as
    /// [`Tracker::placed`] gives it.
    pub fn placed_recent(&self, image: ProcessKey, now: std::time::Instant) -> Option<Option<AgentTag>> {
        self.lookup(image).or_else(|| self.departed.found(image, now)?.tag.clone().map(Some))
    }

    /// Every process image held in the session named `session` or in a
    /// session inside it, as their tags name them: its own images, a
    /// script's whose outer session it is, and so on in, at most
    /// [`MEMBER_DEPTH`] sessions deep. The probing tripwire stops a tripped
    /// session's processes by it.
    pub fn members(&self, session: &str) -> Vec<ProcessKey> {
        let mut within: HashSet<&str> = HashSet::from([session]);
        for _ in 1..MEMBER_DEPTH {
            let before = within.len();
            for tag in self.procs.values().flatten() {
                if tag.outer.as_ref().is_some_and(|o| within.contains(o.session.as_str())) {
                    within.insert(tag.session.as_str());
                }
            }
            if within.len() == before {
                break;
            }
        }
        self.procs
            .iter()
            .filter(|(_, tag)| tag.as_ref().is_some_and(|t| within.contains(t.session.as_str())))
            .map(|(k, _)| *k)
            .collect()
    }

    /// Every process held in a session now, with its tag.
    pub fn in_sessions(&self) -> impl Iterator<Item = (ProcessKey, &AgentTag)> {
        self.procs.iter().filter_map(|(k, tag)| tag.as_ref().map(|t| (*k, t)))
    }

    /// Of `pids`, each that is known: its latest image and session, or None
    /// for one in no session. One that ended is known for
    /// [`DEPARTED_GRACE`], for a question that names a pid alone and comes
    /// after its end.
    pub fn by_pid(&self, pids: &HashSet<u32>, now: std::time::Instant) -> HashMap<u32, Option<(ProcessKey, AgentTag)>> {
        let mut found = HashMap::new();
        if pids.is_empty() {
            return found;
        }
        // The oldest first, so that a pid's latest image is the one kept.
        for (at, k) in self.departed.order.iter().filter(|(_, k)| pids.contains(&k.pid)) {
            if let Some(tag) = self.departed.found(*k, now).filter(|d| d.at == *at).and_then(|d| d.tag.clone()) {
                found.insert(k.pid, Some((*k, tag)));
            }
        }
        for (k, tag) in self.procs.iter().filter(|(k, _)| pids.contains(&k.pid)) {
            found.insert(k.pid, tag.clone().map(|t| (*k, t)));
        }
        found
    }

    /// The tag of a process held in the session named `session` now, the
    /// session's own and no session inside it: None for a name lineage holds
    /// no process of. Read for a request about one session by name, and as a
    /// session's process ends: one look through the table, which is some
    /// microseconds at 2,000 processes, and no index to keep.
    pub fn session_tag(&self, session: &str) -> Option<AgentTag> {
        self.procs.values().flatten().find(|t| t.session == session).cloned()
    }

    /// The session around the session named `session`, as its root's own
    /// tag names it: an agent's login, a script's agent; once the root has
    /// ended, as lineage noted it when it tracked a process of the session,
    /// kept while anything of the session or of a session inside it runs, found
    /// at once. None for a name lineage did not make, once nothing of the
    /// session or inside it runs and [`Tracker::forget_ended_outers`] has
    /// counted, and for a session inside none.
    pub fn outer_of(&self, session: &str) -> Option<Outer> {
        let root = session.split_once('.').and_then(|(pid, generation)| Some(ProcessKey { pid: pid.parse().ok()?, generation: generation.parse().ok()? }));
        if let Some(tag) = root.and_then(|key| self.procs.get(&key)).and_then(Option::as_ref).filter(|t| t.session == session) {
            return tag.outer.clone();
        }
        self.outers.get(session).map(|n| n.outer.clone())
    }

    /// The session around each session forgotten once nothing of that
    /// session, or of any session inside it, has run for [`OUTER_GRACE`]:
    /// each session a process is tracked in kept, and each around it, out to
    /// the outermost; one found with nothing running is stamped then, and
    /// forgotten at a later count past the grace, so a charge made a moment
    /// after its last process ended, as Linux's of a place past the budget
    /// is, still finds it whatever forget a session forces between. Past
    /// [`OUTERS_MOST`] the ended ones longest gone go first, whatever their
    /// grace.
    pub fn forget_ended_outers(&mut self) {
        self.forget_ended_outers_at(std::time::Instant::now());
    }

    /// [`Tracker::forget_ended_outers`] as of `now`.
    pub fn forget_ended_outers_at(&mut self, now: std::time::Instant) {
        let mut live: HashSet<&str> = HashSet::new();
        for t in self.procs.values().flatten() {
            let mut at = t.session.as_str();
            // Each session's outer is out of it; the steps are bounded all
            // the same, as lineage bounds a chain.
            for _ in 0..16 {
                if !live.insert(at) {
                    break;
                }
                match self.outers.get(at) {
                    Some(n) => at = n.outer.session.as_str(),
                    None => break,
                }
            }
        }
        let live: HashSet<String> = live.into_iter().map(str::to_owned).collect();
        for (s, n) in &mut self.outers {
            n.gone = if live.contains(s) { None } else { n.gone.or(Some(now)) };
        }
        self.outers.retain(|_, n| n.gone.is_none_or(|g| now.saturating_duration_since(g) <= OUTER_GRACE));
        if self.outers.len() > OUTERS_MOST {
            let mut ended: Vec<(std::time::Instant, String)> = self.outers.iter().filter_map(|(s, n)| Some((n.gone?, s.clone()))).collect();
            ended.sort();
            for (_, s) in ended.into_iter().take(self.outers.len() - OUTERS_MOST) {
                self.outers.remove(&s);
            }
        }
        self.outers_at = OUTERS_KEPT.max(2 * self.outers.len());
    }

    /// Processes currently tracked, not counting execs still pending.
    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(pid: u32, ver: u32) -> ProcessToken {
        ProcessToken::for_test(pid, ver)
    }

    /// The key alone, for the questions that take one.
    fn k(pid: u32, ver: u32) -> ProcessKey {
        t(pid, ver).key
    }

    fn rules() -> Vec<RootRule> {
        vec![
            RootRule {
                kind: AgentKind::ClaudeCode,
                matcher: Matcher::FileName("claude".into()),
            },
            RootRule {
                kind: AgentKind::Codex,
                matcher: Matcher::SigningId("codex".into()),
            },
        ]
    }

    fn exec<'a>(
        token: ProcessToken,
        prior: Option<ProcessToken>,
        parent: Option<ProcessToken>,
        path: &'a str,
    ) -> Exec<'a> {
        Exec {
            token,
            prior_token: prior,
            parent_token: parent,
            path,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        }
    }

    /// A terminal shell, started before the tracker, launches claude, which
    /// forks a shell that runs marker.
    #[test]
    fn marker_under_claude_is_tagged_with_the_session() {
        let mut tr = Tracker::new(rules());
        let shell = t(100, 1);

        let claude_fork = t(200, 1);
        assert_eq!(tr.on_fork(claude_fork, shell), None);
        let claude = t(200, 2);
        let tag = tr
            .on_exec(&exec(claude, Some(claude_fork), Some(shell), "/Users/dev/.local/bin/claude"))
            .expect("claude starts a session");
        assert_eq!(tag.kind, AgentKind::ClaudeCode);
        assert_eq!(tag.root_token, claude);
        assert_eq!(tag.session, "200.2");

        let bash_fork = t(300, 1);
        assert_eq!(tr.on_fork(bash_fork, claude), Some(tag.clone()));
        let bash = t(300, 2);
        assert_eq!(tr.on_exec(&exec(bash, Some(bash_fork), Some(claude), "/bin/bash")), Some(tag.clone()));

        let marker_fork = t(400, 1);
        tr.on_fork(marker_fork, bash);
        let marker = t(400, 2);
        assert_eq!(
            tr.on_exec(&exec(marker, Some(marker_fork), Some(bash), "/opt/guard/bin/marker")),
            Some(tag)
        );
    }

    /// A path rule with `*` in it names an agent whose binary sits in a
    /// folder named by its version, in any home; one without stays exact.
    #[test]
    fn a_path_rule_with_a_star_stands_for_any_one_name() {
        let claude = Matcher::Path("/home/*/.local/share/claude/versions/*".into());
        let e = |path| exec(t(1, 1), None, None, path);
        assert!(claude.matches(&e("/home/dev/.local/share/claude/versions/2.1.327")));
        assert!(claude.matches(&e("/home/ci/.local/share/claude/versions/3.0.0")));
        for other in [
            "/home/dev/.local/share/claude/versions",
            "/home/dev/.local/share/claude/versions/2.1.327/extra",
            "/home/dev/.local/share/claude/Versions/2.1.327",
            "/root/.local/share/claude/versions/2.1.327",
            "/home/.local/share/claude/versions/2.1.327",
            "/home//.local/share/claude/versions/2.1.327",
        ] {
            assert!(!claude.matches(&e(other)), "{other}");
        }
        let anywhere = Matcher::Path("/**/claude/versions/*".into());
        for home in ["/home/dev/.local/share", "/root/.local/share", "/srv/homes/corp/dev/data", ""] {
            assert!(path_matches(&format!("{home}/claude/versions/2.1.327"), "/**/claude/versions/*"), "{home:?}");
        }
        for other in ["/home/dev/claude/versions", "/home/dev/claude/versions/2.1.327/extra", "/home/dev/xclaude/versions/2.1.327", "claude/versions/2.1.327"] {
            assert!(!anywhere.matches(&e(other)), "{other}");
        }
        assert!(!path_matches("/a/b", "/**"), "no name after the folders");
        let exact = Matcher::Path("/opt/agent-sh".into());
        assert!(exact.matches(&e("/opt/agent-sh")) && !exact.matches(&e("/opt/agent-shx")));
        assert!(!path_matches("/opt/agent-sh", "/opt/agent-sh"), "no star, no pattern");
        assert!(!path_matches("relative/x", "relative/*"));
    }

    /// A program an update replaced since it started, as Linux names it, is
    /// still the agent when tracking starts after the update.
    #[test]
    fn a_file_name_rule_knows_a_program_replaced_since_it_started() {
        let codex = Matcher::FileName("codex".into());
        let e = |path| exec(t(1, 1), None, None, path);
        assert!(codex.matches(&e("/usr/bin/codex")) && codex.matches(&e("/usr/bin/codex (deleted)")));
        for other in ["/usr/bin/codex (deleted) (deleted)", "/usr/bin/codex2 (deleted)", "/usr/bin/codex/x", "/usr/bin/ (deleted)"] {
            assert!(!codex.matches(&e(other)), "{other}");
        }
        let any = Matcher::FileName("codex-*".into());
        assert!(any.matches(&e("/x/codex-app-server")) && any.matches(&e("/x/codex-x86_64-unknown-linux-musl (deleted)")));
        assert!(!any.matches(&e("/x/codex")) && !any.matches(&e("/x/codex-")) && !any.matches(&e("/x/codex-/y")) && !any.matches(&e("/x/my-codex-a")));
        let place = Matcher::Path("/**/node_modules/@github/*/copilot".into());
        assert!(place.matches(&e("/p/node_modules/@github/copilot-linux-x64/copilot (deleted)")));
        assert!(!place.matches(&e("/p/node_modules/@github/copilot-linux-x64/copilot2 (deleted)")));
    }

    /// An interpreter given a link to an agent's script, as npm puts one on
    /// the PATH, runs the agent, and is the agent's own process.
    #[test]
    fn a_script_agent_is_known_through_the_link_on_the_path() {
        let rule = RootRule { kind: AgentKind::GeminiCli, matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()) };
        let mut tr = Tracker::new(vec![rule]);
        tr.seed(&[]);
        let (link, real) = ("/home/dev/.npm-global/bin/gemini", "/home/dev/.npm-global/lib/node_modules/@google/gemini-cli/bundle/gemini.js");
        let run = |pid, script, real_script| Exec { script: Some(script), real_script, ..exec(t(pid, 2), Some(t(pid, 1)), Some(t(1, 1)), "/usr/bin/node") };
        assert_eq!(tr.on_exec(&run(10, link, Some(real))).map(|g| g.kind), Some(AgentKind::GeminiCli));
        assert!(tr.is_own(k(10, 2)));
        assert_eq!(tr.on_exec(&run(11, link, None)), None, "a link whose target is not known");
        assert_eq!(tr.on_exec(&run(12, link, Some("/home/dev/app/gemini.js"))), None, "another program's");
    }

    #[test]
    fn marker_from_a_developer_shell_is_not_tagged() {
        let mut tr = Tracker::new(rules());
        let shell = t(100, 1);
        let marker = t(500, 2);
        tr.on_fork(t(500, 1), shell);
        assert_eq!(
            tr.on_exec(&exec(marker, Some(t(500, 1)), Some(shell), "/opt/guard/bin/marker")),
            None
        );
        assert_eq!(tr.attribute(marker, Some(shell)), None);
    }

    #[test]
    fn exec_keeps_the_tag_even_without_a_parent_token() {
        let mut tr = Tracker::new(rules());
        let claude = t(200, 2);
        let tag = tr.on_exec(&exec(claude, None, None, "/x/claude")).unwrap();
        // The same process execs again; its parent is unknown.
        let again = t(200, 3);
        assert_eq!(tr.on_exec(&exec(again, Some(claude), None, "/usr/bin/python3")), Some(tag));
        // The old image's entry is gone.
        assert_eq!(tr.attribute(claude, None), None);
        assert_eq!(tr.len(), 1);
    }

    #[test]
    fn a_forked_child_keeps_its_tag_after_the_parent_exits() {
        let mut tr = Tracker::new(rules());
        let claude = t(200, 2);
        let tag = tr.on_exec(&exec(claude, None, None, "/x/claude")).unwrap();
        let child = t(600, 1);
        tr.on_fork(child, claude);
        tr.on_exit(claude.key);
        // An open from the child, whose parent is now gone.
        assert_eq!(tr.attribute(child, Some(claude)), Some(tag));
    }

    #[test]
    fn an_agent_inside_an_agent_stays_in_the_outer_session() {
        let mut tr = Tracker::new(rules());
        let outer = tr.on_exec(&exec(t(200, 2), None, None, "/x/claude")).unwrap();
        let inner = tr.on_exec(&Exec {
            token: t(700, 2),
            prior_token: None,
            parent_token: Some(t(200, 2)),
            path: "/x/codex",
            signing_id: Some("codex"),
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        });
        assert_eq!(inner, Some(outer));
    }

    /// `sudo` inside a session: it forks, the child becomes root with
    /// setuid, then execs the command. Keyed by the whole audit token, the
    /// command would leave the session when its credentials change.
    #[test]
    fn a_process_that_changes_its_user_stays_in_its_session() {
        let mut tr = Tracker::new(rules());
        let session = tr.on_exec(&exec(t(200, 2), None, None, "/x/claude")).unwrap();
        // sudo, a child of the agent, forks its own child.
        let sudo_child = t(300, 5);
        assert_eq!(tr.on_fork(sudo_child, t(200, 2)), Some(session.clone()));
        // The child calls setuid(0): the same pid and pidversion, root's ids.
        let as_root = ProcessToken::from_fields([501, 0, 0, 0, 0, 300, 100_000, 5]);
        assert_eq!(tr.attribute(as_root, None), Some(session.clone()));
        // Then execs the command, as root, still in the session.
        let command = ProcessToken::from_fields([501, 0, 0, 0, 0, 300, 100_000, 6]);
        let tag = tr.on_exec(&Exec {
            token: command,
            prior_token: Some(as_root),
            parent_token: Some(t(200, 2)),
            path: "/usr/bin/cat",
            signing_id: Some("com.apple.cat"),
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        });
        assert_eq!(tag, Some(session.clone()));
        assert_eq!(tr.attribute(command, None), Some(session));
    }

    #[test]
    fn signing_id_rules_start_sessions() {
        let mut tr = Tracker::new(rules());
        let tag = tr
            .on_exec(&Exec {
                token: t(800, 2),
                prior_token: None,
                parent_token: Some(t(100, 1)),
                path: "/opt/homebrew/bin/node",
                signing_id: Some("codex"),
                team_id: None,
                npm_lifecycle_event: None,
                build_env: None,
                script: None,
                real_script: None,
                dyld_env: false,
                platform: false,
                file: None,
            })
            .unwrap();
        assert_eq!(tag.kind, AgentKind::Codex);
    }

    /// Codex's binary is signed `codex`, team 2DC432GLL2. Anyone can sign a
    /// binary ad hoc with the identifier `codex`, but not with that team, so
    /// a team rule starts a session only for the real one.
    #[test]
    fn team_rules_need_the_team_as_well_as_the_identifier() {
        let rule = RootRule {
            kind: AgentKind::Codex,
            matcher: Matcher::Signed {
                team_id: "2DC432GLL2".into(),
                signing_id: "codex".into(),
            },
        };
        let mut tr = Tracker::new(vec![rule]);
        let signed = |pid, team| Exec {
            token: t(pid, 2),
            prior_token: Some(t(pid, 1)),
            parent_token: Some(t(100, 1)),
            path: "/opt/x/codex",
            signing_id: Some("codex"),
            team_id: team,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        };
        // The real binary.
        assert_eq!(tr.on_exec(&signed(810, Some("2DC432GLL2"))).unwrap().kind, AgentKind::Codex);
        // An ad-hoc copy with the same identifier and no team.
        assert_eq!(tr.on_exec(&signed(811, None)), None);
        // Another team's binary with the same identifier.
        assert_eq!(tr.on_exec(&signed(812, Some("AAAAAAAAAA"))), None);
    }

    /// Cargo runs each package's build script as a program named
    /// `build-script-build` under `target/*/build/`. It starts a build
    /// script session; cargo, rustc and the developer's own program do not.
    #[test]
    fn cargo_build_scripts_start_sessions_and_the_build_itself_does_not() {
        let mut tr = Tracker::new(vec![RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::CargoBuildScript,
        }]);
        let cargo = t(100, 2);
        assert_eq!(tr.on_exec(&exec(cargo, Some(t(100, 1)), Some(t(50, 1)), "/Users/e2/.rustup/toolchains/stable/bin/cargo")), None);
        let run = |pid, path| exec(t(pid, 2), Some(t(pid, 1)), Some(cargo), path);
        let tag = tr.on_exec(&run(201, "/Users/e2/work/target/debug/build/dep-1a2b3c/build-script-build")).expect("build script");
        assert_eq!((tag.kind, tag.root_token), (AgentKind::BuildScript, t(201, 2)));
        assert!(AgentKind::BuildScript.is_script());
        // Cargo 1.100.0's newer build folder layout.
        let newer = tr.on_exec(&run(205, "/Users/e2/work/target/debug/build/dep/1a2b3c4d5e6f7a8b/out/build_script_build"));
        assert_eq!(newer.map(|t| (t.kind, t.root_token)), Some((AgentKind::BuildScript, t(205, 2))));
        let on_linux = tr.on_exec(&run(206, "/home/dev/w/target/debug/build/dep/1a2b3c4d5e6f7a8b/out/build_script_build"));
        assert_eq!(on_linux.map(|t| (t.kind, t.root_token)), Some((AgentKind::BuildScript, t(206, 2))));
        for (pid, path) in [
            (202, "/Users/e2/.rustup/toolchains/stable/bin/rustc"),
            (203, "/Users/e2/work/target/debug/app"),
            (204, "/Users/e2/work/target/debug/build-scripts-are-not-me"),
        ] {
            assert_eq!(tr.on_exec(&run(pid, path)), None, "{path}");
        }
    }

    /// pip runs a package's setup.py, or its PEP 517 hooks, in a Python
    /// process whose environment holds `PIP_REQ_TRACKER`; pip itself holds
    /// none.
    #[test]
    fn python_package_builds_start_sessions_and_pip_itself_does_not() {
        let mut tr = Tracker::new(vec![RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::PythonBuild,
        }]);
        let python = "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9";
        let pip = t(100, 2);
        let with = |pid, var| Exec {
            build_env: var,
            ..exec(t(pid, 2), Some(t(pid, 1)), Some(pip), python)
        };
        assert_eq!(tr.on_exec(&with(100, None)), None, "pip itself");
        for (pid, var) in [
            (201, "PIP_REQ_TRACKER"),
            (202, "PEP517_BUILD_BACKEND"),
            (203, "PIP_BUILD_TRACKER"),
            (205, "_PYPROJECT_HOOKS_BUILD_BACKEND"),
            (206, "UV_INTERNAL__BUILD_DIR"),
        ] {
            let tag = tr.on_exec(&with(pid, Some(var))).expect(var);
            assert_eq!((tag.kind, tag.root_token), (AgentKind::BuildScript, t(pid, 2)));
        }
        assert_eq!(tr.on_exec(&with(204, Some("PIP_NO_INPUT"))), None);
        // Deno's marker is an install script's, not a Python build's.
        assert_eq!(tr.on_exec(&with(207, Some(DENO_LIFECYCLE_VARIABLE))), None);
    }

    /// RubyGems runs each step of a native build as a program of its own in the
    /// extension's folder, by whatever options its version adds. `gem`, `bundle`,
    /// `rake`, Rails, `irb` and a developer's own extension start nothing.
    #[test]
    fn ruby_gem_builds_start_sessions_and_the_developers_own_ruby_does_not() {
        let mut tr = Tracker::new(vec![RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::RubyBuild,
        }]);
        let mut pid = 200;
        let mut run = |path: &str, line: &str, cwd: &str| {
            pid += 1;
            let args: Vec<String> = line.split(' ').map(str::to_owned).collect();
            let script = script_argument(path, &args).and_then(|a| script_path(a, Some(cwd)));
            let e = Exec { script: script.as_deref(), ..exec(t(pid, 2), Some(t(pid, 1)), Some(t(100, 2)), path) };
            tr.on_exec(&e).map(|tag| (tag.kind, tag.root_token == t(pid, 2)))
        };
        let system = "/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby";
        let brew = "/opt/homebrew/Cellar/ruby/3.4.1/bin/ruby";
        let ext = "/Users/e2/.rbenv/versions/3.4.1/lib/ruby/gems/3.4.0/gems/nokogiri-1.18.9/ext/nokogiri";
        let git = "/home/dev/app/vendor/bundle/ruby/3.2.0/bundler/gems/strutil-core-a0b1c2d3e4f5/ext/strutil";
        let rake = "ruby -rrubygems /opt/homebrew/lib/ruby/gems/3.4.0/gems/rake-13.2.1/exe/rake RUBYARCHDIR=/x RUBYLIBDIR=/x";
        for (path, line, cwd) in [
            (system, "ruby -I /Library/Ruby/Site -r ./siteconf20261101-1-x.rb extconf.rb", ext),
            (brew, "ruby -I/opt/homebrew/lib/ruby/site_ruby extconf.rb --with-cflags=-O2", ext),
            ("/usr/bin/ruby3.2", "/usr/bin/ruby3.2 extconf.rb", git),
            ("/usr/bin/ruby3.2", "ruby3.2 mkrf_conf.rb", "/var/lib/gems/3.2.0/gems/x-1.0/ext"),
            (brew, "ruby --encoding utf-8 -W0 extconf.rb", "/opt/homebrew/lib/ruby/gems/3.4.0/gems/x-1.0"),
            (brew, rake, "/opt/homebrew/lib/ruby/gems/3.4.0/gems/llhttp-ffi-0.5.0/ext"),
            ("/usr/bin/make", "make DESTDIR=", ext),
            ("/Library/Developer/CommandLineTools/usr/bin/gnumake", "make -j8 DESTDIR= sitearchdir=./.gem.x sitelibdir=./.gem.x install", ext),
            ("/usr/bin/cmake", "cmake . -DCMAKE_INSTALL_PREFIX=/x", git),
        ] {
            assert_eq!(run(path, line, cwd), Some((AgentKind::BuildScript, true)), "{line}");
        }
        let app = "/Users/e2/app";
        for (path, line, cwd) in [
            (brew, "ruby /opt/homebrew/bin/gem install nokogiri", app),
            (brew, "ruby /opt/homebrew/bin/bundle install", app),
            (brew, "ruby /opt/homebrew/bin/rake compile", app),
            (brew, rake, app),
            (brew, "ruby bin/rails server", app),
            (brew, "ruby /opt/homebrew/bin/irb", app),
            (brew, "ruby /opt/homebrew/bin/rake test", ext),
            (brew, "ruby extconf.rb", "/Users/e2/work/my-gem/ext/my_gem"),
            (brew, "ruby -I. ../../ext/my_gem/extconf.rb", "/Users/e2/work/my-gem/tmp/arm64"),
            (brew, "ruby -e require('mkmf') extconf.rb", ext),
            (brew, "ruby", ext),
            ("/usr/bin/make", "make", app),
            ("/usr/bin/make", "make DESTDIR=/tmp/stage install", app),
            ("/usr/bin/cmake", "cmake --build .", app),
            ("/usr/bin/cmake", "cmake -E touch done", ext),
            ("/usr/bin/cc", "cc -c Makefile", ext),
        ] {
            assert_eq!(run(path, line, cwd), None, "{line} in {cwd}");
        }
    }

    /// What Ruby, `make` and CMake run is given only for a gem's build, so
    /// none is taken for an agent that is a script.
    #[test]
    fn ruby_names_no_agents_script() {
        let line = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let gemini = "/usr/local/lib/node_modules/@google/gemini-cli/dist/index.js";
        assert_eq!(script_argument("/usr/bin/ruby", &line(&["ruby", "-r", "/tmp/x.rb", gemini])), None);
        assert_eq!(script_argument("/usr/bin/make", &line(&["make", "-f", gemini])), None);
        for (path, yes) in [("/usr/bin/ruby", true), ("/usr/bin/ruby3.2", true), ("/x/truffleruby", true), ("/x/ruby-lsp", false), ("/x/rubocop", false), ("/x/cmake-gui", false)] {
            assert_eq!(is_interpreter(path), yes, "{path}");
        }
    }

    /// Deno runs an allowed npm package's lifecycle scripts with its own
    /// marker and no `npm_lifecycle_event`; the npm rule knows them by it.
    /// Deno itself, and a Python build's marker, start no install script.
    #[test]
    fn denos_lifecycle_scripts_start_install_script_sessions() {
        let mut tr = Tracker::new(vec![RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        }]);
        let deno = t(300, 2);
        let with = |pid, var| Exec {
            build_env: var,
            ..exec(t(pid, 2), Some(t(pid, 1)), Some(deno), "/bin/sh")
        };
        assert_eq!(tr.on_exec(&with(300, None)), None, "deno itself");
        let tag = tr.on_exec(&with(301, Some(DENO_LIFECYCLE_VARIABLE))).expect("a lifecycle script");
        assert_eq!((tag.kind, tag.root_token), (AgentKind::InstallScript, t(301, 2)));
        assert_eq!(tr.on_exec(&with(302, Some("_PYPROJECT_HOOKS_BUILD_BACKEND"))), None);
    }

    /// The variables read from an environment are every Python build's and
    /// Deno's, and nothing else.
    #[test]
    fn the_marker_variables_are_the_python_builds_and_denos() {
        let mut want: Vec<&str> = PYTHON_BUILD_VARIABLES.to_vec();
        want.push(DENO_LIFECYCLE_VARIABLE);
        assert_eq!(MARKER_VARIABLES.to_vec(), want);
    }

    /// The package a script claims is read from its own package manager's
    /// variables alone, cut and cleaned, and never for another session.
    #[test]
    fn a_script_claims_a_package_by_its_package_managers_variables() {
        let env: [&[u8]; 6] = [b"HOME=/h", b"npm_package_name=@scope/left-pad", b"npm_package_version=1.3.1", b"CARGO_PKG_NAME=libz-sys", b"CARGO_PKG_VERSION=1.1.9", b"npm_package_name=second"];
        let of = |kind, program: &str, env: &[&[u8]]| claimed_package(kind, program, env.iter().copied()).map(|c| (c.name, c.version));
        let cargo = "/w/target/debug/build/libz-sys-1a/build-script-build";
        assert_eq!(of(AgentKind::InstallScript, "/bin/sh", &env), Some(("@scope/left-pad".into(), Some("1.3.1".into()))));
        assert_eq!(of(AgentKind::BuildScript, cargo, &env), Some(("libz-sys".into(), Some("1.1.9".into()))));
        assert_eq!(of(AgentKind::BuildScript, "/usr/bin/python3", &env), None, "a Python build inside an npm script");
        assert_eq!(of(AgentKind::ClaudeCode, "/bin/sh", &env), None);
        assert_eq!(of(AgentKind::InstallScript, "/bin/sh", &[b"npm_package_name=", b"npm_package_version=1", b"npm_package_names=x"]), None);
        assert_eq!(of(AgentKind::InstallScript, "/bin/sh", &[b"npm_package_name=a"]), Some(("a".into(), None)));
        let odd = [b"npm_package_name=a\nb \x1b[2J\xe2\x80\xae".to_vec(), [b"npm_package_version=".to_vec(), vec![b'9'; 5000]].concat()];
        let odd: Vec<&[u8]> = odd.iter().map(Vec::as_slice).collect();
        let (name, version) = of(AgentKind::InstallScript, "/bin/sh", &odd).unwrap();
        assert_eq!((name.as_str(), version.unwrap().len()), ("a?b??[2J???", CLAIMED_VERSION));
    }

    /// A nested build's environment can hold both kinds of marker. Each
    /// rule sees its own, whichever comes first, so a configuration with
    /// only one of the two rules still recognises the process. A single
    /// name, all a record from before holds, reads as it did, and a name is
    /// matched whole, never as part of a longer one.
    #[test]
    fn each_rule_sees_its_own_marker_among_several() {
        let python = RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::PythonBuild,
        };
        let npm = RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        };
        let with = |names| Exec {
            build_env: Some(names),
            ..exec(t(400, 2), Some(t(400, 1)), Some(t(399, 1)), "/bin/sh")
        };
        for names in [
            "PIP_REQ_TRACKER,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT",
            "DENO_INTERNAL_IS_LIFECYCLE_SCRIPT,UV_INTERNAL__BUILD_DIR",
            "PEP517_BUILD_BACKEND,_PYPROJECT_HOOKS_BUILD_BACKEND,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT",
        ] {
            for rule in [&python, &npm] {
                let mut tr = Tracker::new(vec![rule.clone()]);
                let tag = tr.on_exec(&with(names)).unwrap_or_else(|| panic!("{:?} misses {names}", rule.kind));
                assert_eq!((tag.kind, tag.root_token), (rule.kind, t(400, 2)));
            }
        }
        assert!(python.matcher.matches(&with("_PYPROJECT_HOOKS_BUILD_BACKEND")), "one name");
        assert!(!npm.matcher.matches(&with("_PYPROJECT_HOOKS_BUILD_BACKEND")));
        assert!(npm.matcher.matches(&with(DENO_LIFECYCLE_VARIABLE)), "one name");
        assert!(!python.matcher.matches(&with(DENO_LIFECYCLE_VARIABLE)));
        assert!(!python.matcher.matches(&with("PIP_REQ_TRACKER_X,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT_X")));
        assert!(!npm.matcher.matches(&with("PIP_REQ_TRACKER_X,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT_X")));
        assert!(!python.matcher.matches(&with("")));
        assert!(MARKER_VARIABLES.iter().all(|n| !n.contains(MARKER_SEPARATOR)));
    }

    /// The rule a session was made by, for a kind with more than one: the
    /// first of that kind the root's exec matches, as the tag takes it, so a
    /// build script's flavour is lineage's decision at the root's exec,
    /// never what its root runs later.
    #[test]
    fn the_rule_a_session_was_made_by_is_given() {
        let rules = vec![
            RootRule { kind: AgentKind::BuildScript, matcher: Matcher::CargoBuildScript },
            RootRule { kind: AgentKind::BuildScript, matcher: Matcher::PythonBuild },
        ];
        let tr = Tracker::new(rules);
        let at = |path, names| Exec { build_env: names, ..exec(t(410, 2), Some(t(410, 1)), Some(t(409, 1)), path) };
        assert_eq!(tr.rule_for(AgentKind::BuildScript, &at("/t/build/x-1/build-script-build", None)), Some(&Matcher::CargoBuildScript));
        assert_eq!(tr.rule_for(AgentKind::BuildScript, &at("/usr/bin/python3.12", Some("PIP_REQ_TRACKER"))), Some(&Matcher::PythonBuild));
        assert_eq!(tr.rule_for(AgentKind::BuildScript, &at("/t/build/x-1/build-script-build", Some("PIP_REQ_TRACKER"))), Some(&Matcher::CargoBuildScript), "the first that matches");
        assert_eq!(tr.rule_for(AgentKind::BuildScript, &at("/usr/bin/python3.12", None)), None);
        assert_eq!(tr.rule_for(AgentKind::InstallScript, &at("/usr/bin/python3.12", Some("PIP_REQ_TRACKER"))), None);
    }

    /// npm execs each lifecycle script as `sh` with `npm_lifecycle_event`
    /// set. Install-time events start an install script session, inherited
    /// by everything the script runs; the project's own scripts, and execs
    /// with no event, do not.
    #[test]
    fn npm_install_scripts_start_sessions_and_the_developers_own_scripts_do_not() {
        let rule = RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        };
        let mut tr = Tracker::new(vec![rule]);
        let npm = t(100, 2);
        tr.on_exec(&exec(npm, Some(t(100, 1)), Some(t(50, 1)), "/opt/homebrew/bin/node"));
        let script = |pid, event| Exec {
            token: t(pid, 2),
            prior_token: Some(t(pid, 1)),
            parent_token: Some(npm),
            path: "/bin/sh",
            signing_id: Some("com.apple.sh"),
            team_id: None,
            npm_lifecycle_event: event,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        };
        for (pid, event) in [(201, "preinstall"), (202, "install"), (203, "postinstall"), (204, "prepare")] {
            let tag = tr.on_exec(&script(pid, Some(event))).expect(event);
            assert_eq!((tag.kind, tag.root_token), (AgentKind::InstallScript, t(pid, 2)));
        }
        // What the script runs is in its session.
        let cat = t(301, 1);
        let session = tr.on_fork(cat, t(203, 2));
        assert_eq!(session.map(|s| s.root_token), Some(t(203, 2)));
        // The developer's own `npm run show` and `npm test`, and no event.
        for (pid, event) in [(401, Some("show")), (402, Some("test")), (403, Some("build")), (404, None)] {
            assert_eq!(tr.on_exec(&script(pid, event)), None, "{event:?}");
        }
    }

    /// The probing tripwire's view of a session: its own processes and
    /// every session's inside it, and the session around it from its
    /// root's tag, while the root runs.
    #[test]
    fn a_sessions_members_take_in_the_sessions_inside_it_and_nothing_beside() {
        let mut all = rules();
        all.push(RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        });
        let mut tr = Tracker::new(all);
        let claude = t(200, 2);
        let agent = tr.on_exec(&exec(claude, Some(t(200, 1)), Some(t(100, 1)), "/Users/dev/.local/bin/claude")).unwrap();
        let npm = t(300, 2);
        tr.on_fork(t(300, 1), claude);
        tr.on_exec(&exec(npm, Some(t(300, 1)), Some(claude), "/opt/homebrew/bin/node"));
        tr.on_fork(t(400, 1), npm);
        let script = tr
            .on_exec(&Exec {
                npm_lifecycle_event: Some("postinstall"),
                ..exec(t(400, 2), Some(t(400, 1)), Some(npm), "/bin/sh")
            })
            .unwrap();
        tr.on_fork(t(401, 1), t(400, 2));
        // Another agent beside it, and the developer's own shell.
        let other = tr.on_exec(&exec(t(500, 2), Some(t(500, 1)), Some(t(100, 1)), "/Users/dev/.local/bin/claude")).unwrap();
        tr.on_fork(t(600, 1), t(100, 1));

        let mut members = tr.members(&agent.session);
        members.sort_by_key(|k| (k.pid, k.generation));
        let keys: Vec<(u32, u32)> = members.iter().map(|k| (k.pid, k.generation)).collect();
        assert_eq!(keys, vec![(200, 2), (300, 2), (400, 2), (401, 1)], "the agent's, its npm, and its script's");
        let mut inner: Vec<u32> = tr.members(&script.session).iter().map(|k| k.pid).collect();
        inner.sort_unstable();
        assert_eq!(inner, vec![400, 401], "a script's alone, not the agent's");
        assert_eq!(tr.members(&other.session).iter().map(|k| k.pid).collect::<Vec<_>>(), vec![500]);
        assert!(tr.members("999.9").is_empty());

        assert_eq!(tr.outer_of(&script.session).map(|o| (o.kind, o.session)), Some((AgentKind::ClaudeCode, agent.session.clone())));
        assert_eq!(tr.outer_of(&agent.session), None, "an agent at the console is inside none");
        assert_eq!(tr.outer_of("claude_code.200.77"), None, "a name lineage did not make");
        // Once its root has ended, the session around it is still known while
        // any of its processes runs, and only then forgotten.
        tr.on_exit(t(400, 2).key);
        assert_eq!(tr.outer_of(&script.session).map(|o| o.session), Some(agent.session.clone()), "its root has ended, its child runs on");
        tr.on_exit(t(401, 1).key);
        let now = std::time::Instant::now();
        tr.forget_ended_outers_at(now);
        tr.forget_ended_outers_at(now + OUTER_GRACE + std::time::Duration::from_secs(1));
        assert_eq!(tr.outer_of(&script.session), None, "none of it is left");
    }

    /// A script the agent's own `npm install` or `cargo build` runs starts a
    /// script session of its own, remembering the agent's, so it never
    /// borrows the agent session's exception or pause. What it runs stays
    /// in the script's session, a script inside a script stays in the
    /// first, and the agent's other processes stay in the agent's.
    #[test]
    fn a_script_inside_an_agent_session_starts_its_own_and_remembers_the_agents() {
        let mut all = rules();
        all.push(RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        });
        all.push(RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::CargoBuildScript,
        });
        let mut tr = Tracker::new(all);
        let claude = t(200, 2);
        let agent = tr.on_exec(&exec(claude, Some(t(200, 1)), Some(t(100, 1)), "/Users/dev/.local/bin/claude")).unwrap();
        let npm = t(300, 2);
        assert_eq!(tr.on_exec(&exec(npm, Some(t(300, 1)), Some(claude), "/opt/homebrew/bin/node")), Some(agent.clone()));

        let postinstall = Exec {
            npm_lifecycle_event: Some("postinstall"),
            ..exec(t(400, 2), Some(t(400, 1)), Some(npm), "/bin/sh")
        };
        tr.on_fork(t(400, 1), npm);
        let script = tr.on_exec(&postinstall).expect("an install script");
        assert_eq!((script.kind, script.root_token, script.session.as_str()), (AgentKind::InstallScript, t(400, 2), "400.2"));
        let outer = script.outer.clone().expect("remembers the agent's session");
        assert_eq!((outer.kind, outer.session.as_str()), (AgentKind::ClaudeCode, "200.2"));
        assert!(script.in_session("400.2") && script.in_session("200.2") && !script.in_session("300.2"));
        assert!(!agent.in_session("400.2"));

        // The same exec seen twice, as AUTH_EXEC then NOTIFY_EXEC: the same tag.
        assert_eq!(tr.on_exec(&postinstall), Some(script.clone()));

        // What the script runs, even with the event still in its
        // environment, is in the script's session, not a new one.
        tr.on_fork(t(500, 1), t(400, 2));
        let node = Exec {
            npm_lifecycle_event: Some("postinstall"),
            ..exec(t(500, 2), Some(t(500, 1)), Some(t(400, 2)), "/opt/homebrew/bin/node")
        };
        assert_eq!(tr.on_exec(&node), Some(script.clone()));
        assert_eq!(tr.attribute(t(500, 2), None), Some(script));

        // The agent's own build: cargo is the agent's, its build script is not.
        let cargo = t(600, 2);
        assert_eq!(tr.on_exec(&exec(cargo, Some(t(600, 1)), Some(claude), "/Users/dev/.cargo/bin/cargo")), Some(agent.clone()));
        let build = tr
            .on_exec(&exec(t(601, 2), Some(t(601, 1)), Some(cargo), "/Users/dev/w/target/debug/build/dep-1/build-script-build"))
            .expect("a build script");
        assert_eq!((build.kind, build.outer.map(|o| o.session)), (AgentKind::BuildScript, Some("200.2".to_owned())));
        assert_eq!(tr.on_exec(&exec(t(602, 2), Some(t(602, 1)), Some(cargo), "/Users/dev/.cargo/bin/rustc")), Some(agent.clone()));

        // An agent inside an agent still stays in the outer session.
        assert_eq!(tr.on_exec(&exec(t(700, 2), Some(t(700, 1)), Some(claude), "/x/claude")), Some(agent));
    }

    /// A session opened at a process the caller names, as `guardd-linux`
    /// opens a CI step's: its forks and execs keep it, a script inside it
    /// starts its own and remembers it, and only a recorded image in no
    /// session, after the seed, can be opened.
    #[test]
    fn a_session_opened_at_a_named_process_holds_what_it_starts() {
        let mut all = rules();
        all.push(RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        });
        let mut tr = Tracker::new(all);
        let runner = t(100, 1);
        let first = t(200, 1);
        tr.on_fork(first, runner);
        assert_eq!(tr.open(first, AgentKind::CiStep, "200.1".into(), &[]), Err(OpenRefused::NotSeeded));
        tr.seed(&[]);
        assert_eq!(tr.open(t(999, 1), AgentKind::CiStep, "999.1".into(), &[]), Err(OpenRefused::Unknown));
        // A child it had already forked joins it.
        tr.on_fork(t(250, 1), first);
        let step = tr.open(first, AgentKind::CiStep, "200.1".into(), &[k(250, 1)]).expect("opened");
        assert_eq!((step.kind, step.session.as_str(), step.root_token, step.outer.clone()), (AgentKind::CiStep, "200.1", first, None));
        assert_eq!(tr.attribute(t(250, 1), None), Some(step.clone()));
        assert_eq!(tr.open(first, AgentKind::CiStep, "200.1".into(), &[]), Err(OpenRefused::InSession));
        assert_eq!(tr.attribute(runner, None), None, "the runner stays out");
        // The step's bash, then npm, then an install script.
        tr.on_fork(t(300, 1), first);
        let bash = t(300, 2);
        assert_eq!(tr.on_exec(&exec(bash, Some(t(300, 1)), Some(first), "/usr/bin/bash")), Some(step.clone()));
        tr.on_fork(t(400, 1), bash);
        let npm = t(400, 2);
        assert_eq!(tr.on_exec(&exec(npm, Some(t(400, 1)), Some(bash), "/usr/bin/node")), Some(step.clone()));
        tr.on_fork(t(500, 1), npm);
        let postinstall = Exec {
            npm_lifecycle_event: Some("postinstall"),
            ..exec(t(500, 2), Some(t(500, 1)), Some(npm), "/bin/sh")
        };
        let script = tr.on_exec(&postinstall).expect("an install script");
        assert_eq!((script.kind, script.outer.map(|o| o.session)), (AgentKind::InstallScript, Some("200.1".to_owned())));
        // An agent started in the step stays in the step's session.
        assert_eq!(tr.on_exec(&exec(t(600, 2), Some(t(600, 1)), Some(bash), "/x/claude")), Some(step.clone()));
        // A process inside a session cannot be opened again, the script's either.
        assert_eq!(tr.open(t(500, 2), AgentKind::CiStep, "500.2".into(), &[]), Err(OpenRefused::InSession));
        // The root ends; what it started keeps the session.
        tr.on_exit(k(200, 1));
        assert_eq!(tr.attribute(bash, None), Some(step));
    }

    /// A seed given an opened session judges what runs below its root
    /// inside it: a script nests with it as its outer session, an agent
    /// stays in it, and a process outside it is in none.
    #[test]
    fn a_seed_given_an_opened_session_judges_what_is_below_it_inside_it() {
        let mut all = rules();
        all.push(RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        });
        let run = |pid: u32, ppid: u32, path: &str, event: Option<&str>| Running {
            token: t(pid, 1),
            ppid,
            exec: true,
            path: path.into(),
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: event.map(str::to_owned),
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            account: None,
            file: None,
        };
        let running = [
            run(100, 1, "/usr/bin/bash", None),
            run(200, 100, "/opt/guard/bin/guard-session", None),
            run(300, 200, "/usr/bin/bash", None),
            run(400, 300, "/x/claude", None),
            run(500, 300, "/bin/sh", Some("postinstall")),
        ];
        let step = AgentTag {
            kind: AgentKind::CiStep,
            session: "200.9".into(),
            root_token: t(200, 1),
            outer: None,
        };
        let mut tr = Tracker::new(all);
        tr.seed_with(&running, std::slice::from_ref(&step));
        assert_eq!(tr.attribute(t(300, 1), None), Some(step.clone()));
        assert_eq!(tr.attribute(t(400, 1), None), Some(step.clone()), "an agent stays in the step");
        let script = tr.attribute(t(500, 1), None).expect("a script's session");
        assert_eq!((script.kind, script.outer.map(|o| o.session)), (AgentKind::InstallScript, Some("200.9".to_owned())));
        assert_eq!(tr.attribute(t(100, 1), None), None);
    }

    #[test]
    fn unknown_processes_fall_back_to_their_parent() {
        let mut tr = Tracker::new(rules());
        let claude = t(200, 2);
        let tag = tr.on_exec(&exec(claude, None, None, "/x/claude")).unwrap();
        // A process never seen at fork or exec, whose parent is the agent.
        assert_eq!(tr.attribute(t(900, 1), Some(claude)), Some(tag));
        // One whose parent is unknown too.
        assert_eq!(tr.attribute(t(901, 1), Some(t(902, 1))), None);
        assert_eq!(tr.attribute(t(903, 1), None), None);
    }

    /// An exec another client refuses, such as an agent's `launchctl
    /// bootout` of Guard: the process carries on as its old image, still in
    /// its session, and so do its later children.
    #[test]
    fn a_refused_exec_leaves_the_process_and_its_children_in_their_session() {
        let mut tr = Tracker::new(rules());
        let claude = t(200, 2);
        let session = tr.on_exec(&exec(claude, None, None, "/x/claude")).unwrap();
        let child = t(300, 1);
        tr.on_fork(child, claude);
        let launchctl = t(300, 2);
        let asked = tr.on_auth_exec(&exec(launchctl, Some(child), Some(claude), "/bin/launchctl"));
        assert_eq!(asked, Some(session.clone()));
        // Refused: no NOTIFY_EXEC follows. The parent exits, then the child
        // forks; neither loses the session.
        tr.on_exit(claude.key);
        assert_eq!(tr.attribute(child, None), Some(session.clone()));
        assert_eq!(tr.on_fork(t(301, 1), child), Some(session.clone()));
        // It tries again, and this time the exec happens.
        let sh = t(300, 3);
        assert_eq!(tr.on_auth_exec(&exec(sh, Some(child), Some(claude), "/bin/sh")), Some(session.clone()));
        assert_eq!(tr.on_exec(&exec(sh, Some(child), Some(claude), "/bin/sh")), Some(session.clone()));
        assert_eq!(tr.attribute(child, None), None, "the old image is gone");
        assert_eq!(tr.attribute(sh, None), Some(session));
        tr.on_exit(sh.key);
        tr.on_exit(k(301, 1));
        assert!(tr.is_empty() && tr.pending.is_empty());
    }

    /// Between AUTH_EXEC and NOTIFY_EXEC both images are known; the commit
    /// keeps the tag given at AUTH_EXEC, and an exec whose commit is never
    /// seen is cleaned up when its process exits.
    #[test]
    fn a_pending_exec_is_known_by_its_new_image_and_cleaned_up_at_exit() {
        let mut tr = Tracker::new(rules());
        let shell = t(100, 1);
        tr.on_fork(shell, t(1, 1));
        let claude = t(200, 2);
        let tag = tr.on_auth_exec(&exec(claude, Some(t(200, 1)), Some(shell), "/x/claude")).unwrap();
        assert_eq!(tr.attribute(claude, None), Some(tag.clone()));
        assert_eq!(tr.on_fork(t(201, 1), claude), Some(tag.clone()));
        // Its commit is missed; it exits as its new image.
        tr.on_fork(t(200, 1), shell);
        tr.on_exit(claude.key);
        assert_eq!(tr.attribute(t(200, 1), None), None, "the image it replaced is forgotten");
        assert!(tr.pending.is_empty());
    }

    #[test]
    fn exit_forgets_the_process() {
        let mut tr = Tracker::new(rules());
        let claude = t(200, 2);
        tr.on_exec(&exec(claude, None, None, "/x/claude"));
        assert_eq!(tr.len(), 1);
        tr.on_exit(claude.key);
        assert!(tr.is_empty());
    }

    /// A platform that learns by other means which session a recorded image
    /// is in, as the Linux daemon does of a child the connector reported as
    /// another's, can give it that session, or take it back; its children
    /// forked since inherit what it has then, and an image never recorded
    /// is not made up.
    #[test]
    fn a_recorded_image_can_be_given_another_session_and_back() {
        let mut tr = Tracker::new(rules());
        tr.seed(&[]);
        let claude = t(200, 2);
        let tag = tr.on_exec(&exec(claude, None, None, "/x/claude"));
        let shell = t(100, 1);
        let child = t(300, 1);
        tr.on_fork(child, shell);
        assert_eq!(tr.attribute(child, None), None);
        assert!(tr.retag(child.key, tag.clone()));
        assert_eq!(tr.attribute(child, None), tag);
        let grandchild = t(301, 1);
        tr.on_fork(grandchild, child);
        assert_eq!(tr.attribute(grandchild, None), tag, "inherited");
        assert!(tr.retag(child.key, None));
        assert_eq!(tr.attribute(child, None), None);
        assert!(!tr.retag(t(999, 1).key, tag), "not recorded");
        assert_eq!(tr.attribute(t(999, 1), None), None);
    }

    /// The agents that are scripts, as the macOS 26 test VM installed them:
    /// Gemini CLI and Copilot CLI, run through `#!/usr/bin/env node`; Cursor's
    /// agent, a shell launcher that runs its own `node` on `index.js`; Aider,
    /// run by Homebrew's Python. Each is named by the end of its script's path,
    /// whatever the prefix or version, and only that agent's script matches.
    #[test]
    fn script_agents_are_recognised_by_their_script_whatever_the_prefix_or_version() {
        let rule = |kind, p: &str| RootRule { kind, matcher: Matcher::Script(p.into()) };
        let rules = vec![
            rule(AgentKind::GeminiCli, "/node_modules/@google/gemini-cli/bundle/gemini.js"),
            rule(AgentKind::CopilotCli, "/node_modules/@github/copilot/npm-loader.js"),
            rule(AgentKind::CursorAgent, "/.local/share/cursor-agent/versions/*/cursor-agent"),
            rule(AgentKind::CursorAgent, "/.local/share/cursor-agent/versions/*/index.js"),
            rule(AgentKind::Aider, "/Cellar/aider/*/libexec/bin/aider"),
            RootRule {
                kind: AgentKind::OpenCode,
                matcher: Matcher::Signed { team_id: "5NZ4Q7NXJ4".into(), signing_id: "opencode".into() },
            },
        ];
        let mut tr = Tracker::new(rules);
        let run = |tr: &mut Tracker, pid, path: &str, script: Option<&str>| {
            tr.on_exec(&Exec { script, ..exec(t(pid, 2), Some(t(pid, 1)), Some(t(1, 1)), path) }).map(|s| s.kind)
        };
        for (pid, path, script, want) in [
            // Endpoint Security names the script a first line runs, links resolved.
            (10, "/usr/bin/env", "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js", AgentKind::GeminiCli),
            (11, "/usr/bin/env", "/opt/homebrew/lib/node_modules/@github/copilot/npm-loader.js", AgentKind::CopilotCli),
            (12, "/usr/bin/env", "/Users/admin/.local/share/cursor-agent/versions/2026.11.19-f005e9d/cursor-agent", AgentKind::CursorAgent),
            (13, "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/python", "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/aider", AgentKind::Aider),
            // Another prefix and another version.
            (14, "/Users/e2/.nvm/versions/node/v24.1.0/bin/node", "/Users/e2/.nvm/versions/node/v24.1.0/lib/node_modules/@google/gemini-cli/bundle/gemini.js", AgentKind::GeminiCli),
            (15, "/Users/admin/.local/share/cursor-agent/versions/2027.1.2-abc/node", "/Users/admin/.local/share/cursor-agent/versions/2027.1.2-abc/index.js", AgentKind::CursorAgent),
            (16, "/usr/local/Cellar/aider/0.90.0/libexec/bin/python", "/usr/local/Cellar/aider/0.90.0/libexec/bin/aider", AgentKind::Aider),
        ] {
            assert_eq!(run(&mut tr, pid, path, Some(script)), Some(want), "{script}");
        }
        // Neighbours of each: another package's script, another file in the
        // agent's own folder, a pattern's folder missing, no script.
        for (pid, script) in [
            (20, "/opt/homebrew/lib/node_modules/@google/gemini-cli-core/bundle/gemini.js"),
            (21, "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/other.js"),
            (22, "/opt/homebrew/lib/node_modules/@github/copilot/index.js"),
            (23, "/Users/admin/.local/share/cursor-agent/index.js"),
            (24, "/opt/homebrew/Cellar/aider/libexec/bin/aider"),
            (25, "/opt/homebrew/bin/gemini"),
        ] {
            assert_eq!(run(&mut tr, pid, "/opt/homebrew/bin/node", Some(script)), None, "{script}");
        }
        assert_eq!(run(&mut tr, 26, "/opt/homebrew/bin/node", None), None);
        // OpenCode, a signed binary, by its team.
        let opencode = Exec {
            signing_id: Some("opencode"),
            team_id: Some("5NZ4Q7NXJ4"),
            ..exec(t(30, 2), Some(t(30, 1)), Some(t(1, 1)), "/opt/homebrew/lib/node_modules/opencode-ai/bin/opencode.exe")
        };
        assert_eq!(tr.on_exec(&opencode).map(|s| s.kind), Some(AgentKind::OpenCode));
    }

    /// An interpreter's script is its first argument that is not an option;
    /// any other program has none. Patterns match folder by folder, folding
    /// case and resolving dots.
    #[test]
    fn an_interpreters_script_is_its_first_argument_that_is_not_an_option() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let gemini = "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js";
        assert_eq!(script_argument("/opt/homebrew/bin/node", &args(&["node", "--no-warnings", gemini, "--version"])), Some(gemini));
        assert_eq!(script_argument("/opt/homebrew/Cellar/python@3.13/3.13.1/bin/python3.13", &args(&["python3.13", "-I", "/x/aider"])), Some("/x/aider"));
        assert_eq!(script_argument("/usr/bin/python3", &args(&["python3"])), None);
        assert_eq!(script_argument("/bin/cat", &args(&["cat", gemini])), None, "not an interpreter");
        assert_eq!(script_argument("/x/python3.x", &args(&["p", gemini])), None);
        assert!(script_matches("/OPT/homebrew/lib/node_modules/@google/x/../gemini-cli/./bundle/gemini.js", "/node_modules/@google/gemini-cli/bundle/gemini.js"));
        assert!(!script_matches("node_modules/@google/gemini-cli/bundle/gemini.js", "/node_modules/@google/gemini-cli/bundle/gemini.js"), "relative");
        assert!(!script_matches("/bundle/gemini.js", "/node_modules/@google/gemini-cli/bundle/gemini.js"), "shorter than the pattern");
    }

    /// Case is folded beyond ASCII, as APFS folds it: the Kelvin sign is a
    /// `k`, and a Cyrillic or accented capital is its small letter.
    #[test]
    fn script_patterns_fold_case_beyond_ascii() {
        assert!(script_matches("/opt/homebrew/lib/node_modules/@\u{212A}ilo/cli/bundle/main.js", "/node_modules/@kilo/cli/bundle/main.js"));
        assert!(script_matches("/Users/e2/ПРОЕКТ/ÉTÉ/agent.js", "/проект/été/agent.js"));
        assert!(!script_matches("/Users/e2/проект/ete/agent.js", "/проект/été/agent.js"), "an accent is not case");
    }

    /// The long s, sharp s and ligatures are their ASCII letters, as APFS
    /// takes them, so a script spelt with one is still the agent's.
    #[test]
    fn script_patterns_fold_the_letters_apfs_takes_as_ascii() {
        let pattern = "/node_modules/@google/gemini-cli/bundle/gemini.js";
        for spelt in [
            "/opt/homebrew/lib/node_moduleſ/@google/gemini-cli/bundle/gemini.js",
            "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.jſ",
            "/OPT/HOMEBREW/LIB/NODE_MODULEſ/@GOOGLE/GEMINI-CLI/BUNDLE/GEMINI.JS",
        ] {
            assert!(script_matches(spelt, pattern), "{spelt}");
        }
        assert!(script_matches("/x/claß/ﬁle.js", "/class/file.js"));
        assert!(!script_matches("/x/clas/file.js", "/claß/file.js"), "one s is not ß");
    }

    /// An option that takes a value does not hide the script after it, for
    /// node and for Python, in each form each accepts. Where the program is
    /// code, a module, a `package.json` script or standard input, no script
    /// file runs.
    #[test]
    fn options_that_take_a_value_do_not_hide_the_script() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let node = |a: &[&str]| script_argument("/opt/homebrew/bin/node", &args(a)).map(str::to_owned);
        let python = |a: &[&str]| script_argument("/usr/bin/python3", &args(a)).map(str::to_owned);
        let js = Some("/x/gemini.js".to_owned());
        for a in [
            &["node", "-r", "./hook.js", "/x/gemini.js"][..],
            &["node", "--require", "hook", "/x/gemini.js"],
            &["node", "--require=hook", "/x/gemini.js"],
            &["node", "--import", "tsx", "--loader", "l.mjs", "--experimental-loader", "m.mjs", "/x/gemini.js"],
            &["node", "--env-file", ".env", "-C", "dev", "--conditions", "x", "/x/gemini.js"],
            &["node", "--input-type", "module", "--inspect-port", "9339", "--title", "t", "/x/gemini.js", "-r"],
            &["node", "--env_file", ".env", "/x/gemini.js"],
            &["node", "--inspect", "--no-warnings", "/x/gemini.js"],
            &["node", "--max-old-space-size=8192", "/x/gemini.js"],
            &["node", "--title", "-x", "/x/gemini.js"],
            &["node", "--", "/x/gemini.js"],
        ] {
            assert_eq!(node(a), js, "{a:?}");
        }
        for a in [
            &["node", "-e", "require('/x/gemini.js')"][..],
            &["node", "--eval=x", "/x/gemini.js"],
            &["node", "-p", "1", "/x/gemini.js"],
            &["node", "--print", "1"],
            &["node", "-pe", "1"],
            &["node", "--run", "build"],
            &["node", "-"],
            &["node", "-r", "hook"],
        ] {
            assert_eq!(node(a), None, "{a:?}");
        }
        let py = Some("/x/aider".to_owned());
        for a in [
            &["python3", "-W", "ignore", "/x/aider"][..],
            &["python3", "-Wignore", "/x/aider"],
            &["python3", "-X", "dev", "-Xutf8", "/x/aider"],
            &["python3", "-IBW", "ignore", "/x/aider"],
            &["python3", "--check-hash-based-pycs", "never", "/x/aider"],
            &["python3", "-I", "--", "/x/aider"],
        ] {
            assert_eq!(python(a), py, "{a:?}");
        }
        for a in [
            &["python3", "-c", "import aider", "/x/aider"][..],
            &["python3", "-Ic", "x"],
            &["python3", "-m", "aider"],
            &["python3", "-mpip", "install"],
            &["python3", "-"],
        ] {
            assert_eq!(python(a), None, "{a:?}");
        }
        // Bun's options are not known, so none takes a value.
        assert_eq!(script_argument("/x/bun", &args(&["bun", "-r", "/x/gemini.js"])), Some("/x/gemini.js"));
    }

    /// Bun's `run`, and Deno's `run`, `test` and `task`, as the first
    /// argument that is not an option, are passed over, so the script after
    /// them, past any option, is the one matched; a session's root started
    /// so is recognised. Only that first word is a subcommand, and Node.js's
    /// and Python's arguments are read as before.
    #[test]
    fn bun_and_deno_subcommands_do_not_hide_the_script() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let gemini = "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js";
        for (path, a) in [
            ("/opt/homebrew/bin/bun", &["bun", "run", gemini][..]),
            ("/Users/e2/.bun/bin/bun", &["bun", "run", "--watch", gemini, "--yolo"]),
            ("/x/bun", &["bun", "--smol", "run", gemini]),
            ("/x/bun", &["bun", gemini]),
            ("/x/deno", &["deno", "run", gemini]),
            ("/x/deno", &["deno", "run", "-A", gemini]),
            ("/Users/e2/.deno/bin/deno", &["deno", "run", "--allow-all", "--allow-read=/x", gemini, "run"]),
            ("/x/deno", &["deno", "test", gemini]),
            ("/x/deno", &["deno", "task", gemini]),
            ("/x/deno", &["deno", "-q", "run", "-A", "--", gemini]),
            ("/x/deno", &["deno", gemini]),
        ] {
            assert_eq!(script_argument(path, &args(a)), Some(gemini), "{a:?}");
        }
        assert_eq!(script_argument("/x/bun", &args(&["bun", "run", "run"])), Some("run"), "only the leading word");
        assert_eq!(script_argument("/x/deno", &args(&["deno", "task", "build"])), Some("build"), "a task's name, no file");
        assert_eq!(script_argument("/x/bun", &args(&["bun", "run"])), None);
        assert_eq!(script_argument("/x/bun", &args(&["bun", "test", gemini])), Some("test"), "not Bun's");
        assert_eq!(script_argument("/opt/homebrew/bin/node", &args(&["node", "run", gemini])), Some("run"));
        assert_eq!(script_argument("/usr/bin/python3", &args(&["python3", "task", "/x/aider"])), Some("task"));
        for (pid, path, a) in [
            (10, "/Users/e2/.bun/bin/bun", &["bun", "run", gemini][..]),
            (11, "/Users/e2/.deno/bin/deno", &["deno", "run", "-A", gemini]),
        ] {
            let mut tr = Tracker::new(script_rules());
            let a = args(a);
            let script = script_argument(path, &a).and_then(|s| script_path(s, Some("/Users/e2/project")));
            let e = Exec { script: script.as_deref(), ..exec(t(pid, 2), Some(t(pid, 1)), Some(t(1, 1)), path) };
            assert_eq!(tr.on_exec(&e).map(|s| s.kind), Some(AgentKind::GeminiCli), "{a:?}");
        }
    }

    /// A relative script argument names a file from the process's working
    /// directory, so it is matched joined to that, by name, with no link
    /// followed. Without a working directory it names nothing. Whether a
    /// process is the agent's own still needs an absolute argument.
    #[test]
    fn a_relative_script_is_named_from_the_working_directory() {
        let rel = "./node_modules/@google/gemini-cli/bundle/gemini.js";
        let joined = script_path(rel, Some("/Users/e2/project")).unwrap();
        assert_eq!(joined, "/Users/e2/project/node_modules/@google/gemini-cli/bundle/gemini.js");
        assert!(script_matches(&joined, "/node_modules/@google/gemini-cli/bundle/gemini.js"));
        assert_eq!(
            script_path("../lib/node_modules/x.js", Some("/opt/homebrew/bin")).as_deref(),
            Some("/opt/homebrew/lib/node_modules/x.js")
        );
        assert_eq!(script_path("/a/./b/../c.js", Some("/elsewhere")).as_deref(), Some("/a/c.js"));
        assert_eq!(script_path("x.js", Some("/")).as_deref(), Some("/x.js"));
        assert_eq!(script_path(rel, None), None);
        assert_eq!(script_path(rel, Some("project")), None);

        // A session's root, as `guardd` names its script at exec.
        let mut tr = Tracker::new(script_rules());
        let args: Vec<String> = ["node", "-r", "./hook.js", rel].iter().map(|a| (*a).to_owned()).collect();
        let script = script_argument("/opt/homebrew/bin/node", &args).and_then(|a| script_path(a, Some("/Users/e2/project")));
        let e = Exec { script: script.as_deref(), ..exec(t(10, 2), Some(t(10, 1)), Some(t(1, 1)), "/opt/homebrew/bin/node") };
        assert_eq!(tr.on_exec(&e).map(|s| s.kind), Some(AgentKind::GeminiCli));
        assert_eq!(real_path(rel), None);
    }

    /// A stand-in Gemini CLI in a temporary folder, removed when dropped:
    /// its bundle, a link to it in `bin` as Homebrew makes one, and a
    /// lookalike script elsewhere. Paths are real paths.
    struct Install {
        dir: std::path::PathBuf,
        bundle: String,
        link: String,
        lookalike: String,
    }

    impl Install {
        fn new(name: &str) -> Install {
            let dir = std::env::temp_dir().join(format!("lineage-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let dir = dir.canonicalize().unwrap();
            let bundle = dir.join("lib/node_modules/@google/gemini-cli/bundle/gemini.js");
            let lookalike = dir.join("elsewhere/bundle/gemini.js");
            for file in [&bundle, &lookalike] {
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, "").unwrap();
            }
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            let link = dir.join("bin/gemini");
            std::os::unix::fs::symlink(&bundle, &link).unwrap();
            let s = |p: &std::path::Path| p.to_str().unwrap().to_owned();
            Install { bundle: s(&bundle), link: s(&link), lookalike: s(&lookalike), dir }
        }
    }

    impl Drop for Install {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn script_rules() -> Vec<RootRule> {
        vec![
            RootRule {
                kind: AgentKind::GeminiCli,
                matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()),
            },
            RootRule {
                kind: AgentKind::Aider,
                matcher: Matcher::Script("/Cellar/aider/*/libexec/bin/aider".into()),
            },
            RootRule {
                kind: AgentKind::ClaudeCode,
                matcher: Matcher::FileName("claude".into()),
            },
        ]
    }

    /// Node's exec as `guardd` commits it: its script argument from its
    /// arguments, resolved only when the image it replaces is the agent's
    /// own. The tag, and whether the new image is the agent's own.
    fn run_node(tr: &mut Tracker, token: ProcessToken, prior: ProcessToken, parent: ProcessToken, args: &[&str]) -> (Option<AgentTag>, bool) {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let node = "/opt/homebrew/Cellar/node/24.1.0/bin/node";
        let script = script_argument(node, &args);
        let real = script.filter(|_| tr.is_own(prior.key)).and_then(real_path);
        let e = Exec { script, real_script: real.as_deref(), ..exec(token, Some(prior), Some(parent), node) };
        let tag = tr.on_exec(&e);
        (tag, tr.is_own(token.key))
    }

    /// Gemini CLI as Homebrew starts it: the developer's shell runs the
    /// link, Endpoint Security reports `env` with the bundle as its script,
    /// `env` runs node on the link's path, and node relaunches itself with
    /// an option before that path. Each is the agent's own. Its shell tool,
    /// and anything run from that, is not, even node on the agent's own
    /// script; nor is node on a lookalike, a relative path or a script
    /// that is not there.
    #[test]
    fn a_script_agents_own_process_is_known_through_env_node_and_its_relaunch() {
        let g = Install::new("own");
        let mut tr = Tracker::new(script_rules());
        let shell = t(100, 1);
        tr.on_fork(t(200, 1), shell);
        let env = Exec {
            script: Some(&g.bundle),
            real_script: Some(&g.bundle),
            ..exec(t(200, 2), Some(t(200, 1)), Some(shell), "/usr/bin/env")
        };
        let session = tr.on_exec(&env).expect("Gemini CLI's session");
        assert_eq!((session.kind, session.root_token), (AgentKind::GeminiCli, t(200, 2)));
        assert!(tr.is_own(k(200, 2)), "the root");
        assert!(!tr.is_own(k(200, 1)) && !tr.is_own(shell.key), "the developer's shell and its fork");

        let (tag, own) = run_node(&mut tr, t(200, 3), t(200, 2), shell, &["node", &g.link]);
        assert_eq!((tag, own), (Some(session.clone()), true), "node on the link, resolved");
        assert!(!tr.is_own(k(200, 2)), "the image it replaced is gone");

        // The supervisor relaunches itself; the child is its own once the
        // exec is committed, not while it is pending.
        let supervisor = t(200, 3);
        assert_eq!(tr.on_fork(t(300, 1), supervisor), Some(session.clone()));
        assert!(tr.is_own(k(300, 1)), "a fork copies own-ness");
        let relaunch = ["node", "--max-old-space-size=8192", g.link.as_str(), "--prompt", "x"];
        let args: Vec<String> = relaunch.iter().map(|a| (*a).to_owned()).collect();
        let asked = Exec {
            script: script_argument("/opt/homebrew/bin/node", &args),
            ..exec(t(300, 2), Some(t(300, 1)), Some(supervisor), "/opt/homebrew/bin/node")
        };
        assert_eq!(tr.on_auth_exec(&asked), Some(session.clone()));
        assert!(!tr.is_own(k(300, 2)), "pending");
        let (tag, own) = run_node(&mut tr, t(300, 2), t(300, 1), supervisor, &relaunch);
        assert_eq!((tag, own), (Some(session.clone()), true), "the relaunched child");
        let child = t(300, 2);

        // Its shell tool, and what the shell runs.
        tr.on_fork(t(400, 1), child);
        assert_eq!(tr.on_exec(&exec(t(400, 2), Some(t(400, 1)), Some(child), "/bin/sh")), Some(session.clone()));
        assert!(!tr.is_own(k(400, 2)), "a shell");
        assert_eq!(tr.on_fork(t(401, 1), t(400, 2)), Some(session.clone()));
        assert!(!tr.is_own(k(401, 1)), "a fork of the shell");
        assert_eq!(tr.on_exec(&exec(t(401, 2), Some(t(401, 1)), Some(t(400, 2)), "/bin/cat")), Some(session.clone()));
        assert!(!tr.is_own(k(401, 2)), "cat");
        tr.on_fork(t(402, 1), t(400, 2));
        let (tag, own) = run_node(&mut tr, t(402, 2), t(402, 1), t(400, 2), &["node", &g.bundle, "--read-only"]);
        assert_eq!((tag, own), (Some(session.clone()), false), "node on the real script, run by the shell");
        let (_, own) = run_node(&mut tr, t(400, 3), t(400, 2), child, &["node", &g.link]);
        assert!(!own, "the shell replacing itself with node");

        // From the agent's own process: a lookalike, a relative path and a
        // script that is not there, though its path matches the pattern.
        let gone = format!("{}/x/node_modules/@google/gemini-cli/bundle/gemini.js", g.dir.display());
        let relative = "lib/node_modules/@google/gemini-cli/bundle/gemini.js";
        for (pid, script) in [(500, g.lookalike.as_str()), (501, relative), (502, gone.as_str())] {
            tr.on_fork(t(pid, 1), child);
            assert!(tr.is_own(k(pid, 1)));
            let (tag, own) = run_node(&mut tr, t(pid, 2), t(pid, 1), child, &["node", script]);
            assert_eq!((tag, own), (Some(session.clone()), false), "{script}");
        }
        assert_eq!(real_path(relative), None);

        tr.on_exit(child.key);
        assert!(!tr.is_own(child.key), "gone at exit");
    }

    /// Only a script agent's session has an own process: Claude Code's
    /// root has none, and Gemini CLI started inside its session stays in
    /// it and is not the agent's own either. Aider, whose first line names
    /// its own Python, is its own root; what it runs is not.
    #[test]
    fn only_a_script_agents_session_has_an_own_process() {
        let g = Install::new("only");
        let mut tr = Tracker::new(script_rules());
        let claude = tr.on_exec(&exec(t(200, 2), Some(t(200, 1)), Some(t(100, 1)), "/x/claude")).unwrap();
        assert!(!tr.is_own(k(200, 2)));
        tr.on_fork(t(201, 1), t(200, 2));
        let env = Exec {
            script: Some(&g.bundle),
            real_script: Some(&g.bundle),
            ..exec(t(201, 2), Some(t(201, 1)), Some(t(200, 2)), "/usr/bin/env")
        };
        assert_eq!(tr.on_exec(&env), Some(claude.clone()), "stays in the outer session");
        assert!(!tr.is_own(k(201, 2)));
        let (tag, own) = run_node(&mut tr, t(201, 3), t(201, 2), t(200, 2), &["node", &g.link]);
        assert_eq!((tag, own), (Some(claude), false));

        let script = "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/aider";
        let aider = Exec {
            script: Some(script),
            real_script: Some(script),
            ..exec(t(600, 2), Some(t(600, 1)), Some(t(100, 1)), "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/python")
        };
        assert_eq!(tr.on_exec(&aider).map(|s| s.kind), Some(AgentKind::Aider));
        assert!(tr.is_own(k(600, 2)));
        tr.on_fork(t(601, 1), t(600, 2));
        assert!(tr.is_own(k(601, 1)));
        tr.on_exec(&exec(t(601, 2), Some(t(601, 1)), Some(t(600, 2)), "/usr/bin/git"));
        assert!(!tr.is_own(k(601, 2)), "git, run by Aider");
        // Gemini CLI's script, run by Aider's own process, is not Aider's.
        tr.on_fork(t(602, 1), t(600, 2));
        let (tag, own) = run_node(&mut tr, t(602, 2), t(602, 1), t(600, 2), &["node", &g.link]);
        assert_eq!((tag.map(|s| s.kind), own), (Some(AgentKind::Aider), false));
    }

    /// Kiro CLI and Cline, which are native programs known by their place: the
    /// root is the agent's own, and so is the program it starts itself of
    /// the same agent, as `kiro-cli` starts `kiro-cli-chat` and Cline's script
    /// its native build. A shell, what the shell runs, the agent's program
    /// among it, and another agent's program are not.
    #[test]
    fn an_agent_known_by_its_programs_name_has_an_own_process_too() {
        let rules = || {
            [
                (AgentKind::KiroCli, Matcher::FileName("kiro-cli".into())),
                (AgentKind::KiroCli, Matcher::FileName("kiro-cli-chat".into())),
                (AgentKind::Cline, Matcher::Script("/node_modules/cline/bin/cline".into())),
                (AgentKind::Cline, Matcher::Path("/**/node_modules/cline/bin/*".into())),
                (AgentKind::ClaudeCode, Matcher::FileName("claude".into())),
            ]
            .map(|(kind, matcher)| RootRule { kind, matcher })
            .to_vec()
        };
        let mut tr = Tracker::new(rules());
        let bin = "/home/dev/.local/bin";
        let run = |tr: &mut Tracker, pid, prior: ProcessToken, parent: ProcessToken, path: &str| {
            let tag = tr.on_exec(&exec(t(pid, 2), Some(prior), Some(parent), path));
            (tag.map(|s| s.kind), tr.is_own(k(pid, 2)))
        };
        assert_eq!(run(&mut tr, 200, t(200, 1), t(100, 1), &format!("{bin}/kiro-cli")), (Some(AgentKind::KiroCli), true));
        tr.on_fork(t(201, 1), t(200, 2));
        assert_eq!(run(&mut tr, 201, t(201, 1), t(200, 2), &format!("{bin}/kiro-cli-chat")), (Some(AgentKind::KiroCli), true));
        tr.on_fork(t(202, 1), t(201, 2));
        assert_eq!(run(&mut tr, 202, t(202, 1), t(201, 2), "/bin/bash"), (Some(AgentKind::KiroCli), false));
        tr.on_fork(t(203, 1), t(202, 2));
        assert_eq!(run(&mut tr, 203, t(203, 1), t(202, 2), &format!("{bin}/kiro-cli-chat")), (Some(AgentKind::KiroCli), false), "from its shell");
        tr.on_fork(t(204, 1), t(201, 2));
        assert_eq!(run(&mut tr, 204, t(204, 1), t(201, 2), &format!("{bin}/claude")), (Some(AgentKind::KiroCli), false), "another agent's");

        let cline = "/usr/lib/node_modules/cline/bin/cline";
        let script = Exec { script: Some(cline), real_script: Some(cline), ..exec(t(300, 2), Some(t(300, 1)), Some(t(100, 1)), "/usr/bin/node") };
        assert_eq!(tr.on_exec(&script).map(|s| s.kind), Some(AgentKind::Cline));
        tr.on_fork(t(301, 1), t(300, 2));
        assert_eq!(run(&mut tr, 301, t(301, 1), t(300, 2), "/usr/lib/node_modules/cline/bin/.cline"), (Some(AgentKind::Cline), true));

        // A signed agent is known by its signature, so no name makes one.
        assert_eq!(run(&mut tr, 400, t(400, 1), t(100, 1), &format!("{bin}/claude")), (Some(AgentKind::ClaudeCode), false));
    }

    /// The seed marks the same processes its own as live tracking would:
    /// the root, the relaunched child and a forked copy of it, and an
    /// orphaned root of its own; not a shell, what the shell runs, a
    /// lookalike or a relative script. With no image history, a process
    /// that runs the agent's script under an own parent is its own (the
    /// known limit `running_tag` names). Events after the seed carry on.
    #[test]
    fn the_seed_knows_a_script_agents_own_processes() {
        let g = Install::new("seed");
        let node = |pid, ppid, exec: bool, arg: &str| {
            let mut r = running(pid, ppid, "/opt/homebrew/Cellar/node/24.1.0/bin/node");
            r.exec = exec;
            r.real_script = real_path(arg);
            r.script = Some(r.real_script.clone().unwrap_or_else(|| arg.to_owned()));
            r
        };
        let table = vec![
            running(1, 0, "/sbin/launchd"),
            running(100, 1, "/bin/zsh"),
            node(200, 100, true, &g.link),
            node(300, 200, true, &g.link),
            node(301, 300, false, &g.link),
            running(400, 300, "/bin/sh"),
            running(401, 400, "/bin/cat"),
            node(402, 400, true, &g.bundle),
            node(500, 300, true, &g.lookalike),
            node(501, 300, true, "lib/node_modules/@google/gemini-cli/bundle/gemini.js"),
            node(600, 1, true, &g.link),
            node(700, 300, true, &g.bundle),
        ];
        for order in [table.clone(), table.iter().rev().cloned().collect()] {
            let mut tr = Tracker::new(script_rules());
            tr.seed(&order);
            let own = |pid| tr.is_own(k(pid, 2));
            let session = |pid| tr.attribute(t(pid, 2), None).map(|s| s.session);
            for pid in [200, 300, 301, 600, 700] {
                assert!(own(pid), "{pid}");
            }
            for pid in [1, 100, 400, 401, 402, 500, 501] {
                assert!(!own(pid), "{pid}");
            }
            for pid in [300, 301, 400, 401, 402, 500, 501, 700] {
                assert_eq!(session(pid), Some("200.2".into()), "{pid}");
            }
            assert_eq!(session(600), Some("600.2".into()), "an orphaned root");
            assert_eq!(session(100), None);

            tr.on_fork(t(800, 1), t(300, 2));
            assert!(tr.is_own(k(800, 1)));
            let (_, own) = run_node(&mut tr, t(800, 2), t(800, 1), t(300, 2), &["node", "--max-old-space-size=512", &g.link]);
            assert!(own, "a relaunch after the seed");
            tr.on_fork(t(801, 1), t(400, 2));
            let (_, own) = run_node(&mut tr, t(801, 2), t(801, 1), t(400, 2), &["node", &g.link]);
            assert!(!own, "the shell's, after the seed");
        }
    }

    /// Every kind of root: Claude Code by name, Codex by team, npm's
    /// install scripts and Cargo's build scripts.
    fn all_rules() -> Vec<RootRule> {
        vec![
            RootRule {
                kind: AgentKind::ClaudeCode,
                matcher: Matcher::FileName("claude".into()),
            },
            RootRule {
                kind: AgentKind::Codex,
                matcher: Matcher::Signed {
                    team_id: "2DC432GLL2".into(),
                    signing_id: "codex".into(),
                },
            },
            RootRule {
                kind: AgentKind::InstallScript,
                matcher: Matcher::NpmInstallScript,
            },
            RootRule {
                kind: AgentKind::BuildScript,
                matcher: Matcher::CargoBuildScript,
            },
        ]
    }

    fn running(pid: u32, ppid: u32, path: &str) -> Running {
        Running {
            token: t(pid, 2),
            ppid,
            exec: true,
            path: path.into(),
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            account: None,
            file: None,
        }
    }

    /// A process table as it might be read at start: the developer's shell,
    /// a Claude Code session with its shell, `npm install` and its
    /// postinstall script, a cargo build and its build script, the
    /// developer's own `npm install`, and Codex.
    fn table() -> Vec<Running> {
        let mut postinstall = running(500, 400, "/bin/sh");
        postinstall.npm_lifecycle_event = Some("postinstall".into());
        let mut node = running(600, 500, "/opt/homebrew/bin/node");
        node.npm_lifecycle_event = Some("postinstall".into());
        let mut own_script = running(810, 800, "/bin/sh");
        own_script.npm_lifecycle_event = Some("install".into());
        let mut codex = running(900, 100, "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex");
        codex.signing_id = Some("codex".into());
        codex.team_id = Some("2DC432GLL2".into());
        vec![
            running(1, 0, "/sbin/launchd"),
            running(50, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
            running(100, 50, "/bin/zsh"),
            running(200, 100, "/Users/dev/.local/bin/claude"),
            running(300, 200, "/bin/bash"),
            running(400, 300, "/opt/homebrew/bin/node"),
            postinstall,
            node,
            running(700, 300, "/Users/dev/.cargo/bin/cargo"),
            running(701, 700, "/Users/dev/w/target/debug/build/dep-1/build-script-build"),
            running(800, 100, "/opt/homebrew/bin/node"),
            own_script,
            codex,
        ]
    }

    /// Seeding gives each running process the tag live tracking would have
    /// given it, had it seen each one forked and exec'd in turn, whatever
    /// order the table lists them in.
    #[test]
    fn seeding_builds_the_tree_live_tracking_would_have() {
        let table = table();
        let mut live = Tracker::new(all_rules());
        let by_pid: HashMap<u32, &Running> = table.iter().map(|r| (r.token.key.pid, r)).collect();
        for r in &table {
            let parent = by_pid.get(&r.ppid).map(|p| p.token);
            let forked = t(r.token.key.pid, 1);
            if let Some(p) = parent {
                live.on_fork(forked, p);
            }
            live.on_exec(&Exec {
                token: r.token,
                prior_token: Some(forked),
                parent_token: parent,
                path: &r.path,
                signing_id: r.signing_id.as_deref(),
                team_id: r.team_id.as_deref(),
                npm_lifecycle_event: r.npm_lifecycle_event.as_deref(),
                build_env: r.build_env.as_deref(),
                script: r.script.as_deref(),
                real_script: r.real_script.as_deref(),
                dyld_env: r.dyld_env,
                platform: r.platform,
                file: None,
            });
        }
        for order in [table.clone(), table.iter().rev().cloned().collect()] {
            let mut seeded = Tracker::new(all_rules());
            let report = seeded.seed(&order);
            assert_eq!(
                report,
                Seeded {
                    added: 13,
                    tagged: 9,
                    roots: 5,
                    replayed: Some(0),
                }
            );
            for r in &table {
                assert_eq!(seeded.attribute(r.token, None), live.attribute(r.token, None), "pid {}", r.token.key.pid);
            }
        }

        let mut tr = Tracker::new(all_rules());
        tr.seed(&table);
        let tag = |pid| tr.attribute(t(pid, 2), None);
        assert_eq!(tag(100), None, "the developer's shell");
        let claude = tag(200).expect("Claude Code's session");
        assert_eq!((claude.kind, claude.session.as_str()), (AgentKind::ClaudeCode, "200.2"));
        assert_eq!(tag(400), Some(claude.clone()), "its npm");
        let script = tag(500).expect("the postinstall script's own session");
        assert_eq!((script.kind, script.outer.map(|o| o.session)), (AgentKind::InstallScript, Some("200.2".into())));
        assert_eq!(tag(600).map(|s| s.session), Some("500.2".into()), "what the script runs");
        assert_eq!(tag(701).map(|s| (s.kind, s.outer.map(|o| o.session))), Some((AgentKind::BuildScript, Some("200.2".into()))));
        assert_eq!(tag(800), None, "the developer's own npm");
        assert_eq!(tag(810).map(|s| (s.kind, s.outer)), Some((AgentKind::InstallScript, None)));
        assert_eq!(tag(900).map(|s| s.kind), Some(AgentKind::Codex));
    }

    /// A process that has not exec'd since its fork is a copy of its parent
    /// and shares its session. Once its parent has exited, launchd is its
    /// parent, and it is judged by its image: a copy of the agent is a
    /// session of its own. A shell left behind that way is not recognised.
    #[test]
    fn a_forked_copy_shares_its_parents_session_and_an_orphan_is_judged_by_its_image() {
        let mut tr = Tracker::new(all_rules());
        let mut copy = running(201, 200, "/Users/dev/.local/bin/claude");
        copy.exec = false;
        let mut forked_shell = running(301, 300, "/bin/bash");
        forked_shell.exec = false;
        let mut orphan = running(950, 1, "/Users/dev/.local/bin/claude");
        orphan.exec = false;
        let mut table = table();
        table.extend([copy, forked_shell, orphan, running(960, 1, "/bin/bash")]);
        tr.seed(&table);
        let session = |pid, ver| tr.attribute(t(pid, ver), None).map(|s| s.session);
        assert_eq!(session(201, 2), Some("200.2".into()), "a forked copy of the agent");
        assert_eq!(session(301, 2), Some("200.2".into()), "a forked copy of its shell");
        assert_eq!(session(950, 2), Some("950.2".into()), "an orphaned copy of the agent");
        assert_eq!(session(960, 2), None, "an orphaned shell");
    }

    /// An orphan the platform names before the seed, which the seed records
    /// in no session, as a shell a session left running before a restart
    /// is, is unproven, and so is every process below it in the seed's
    /// table, as `nohup sh -c TOOL &` leaves a job's program below its
    /// wrapper, and every process any of them forks or becomes, their forks
    /// made while the table was read among them. One the seed puts in a
    /// session is not, nor is any process the platform did not name.
    #[test]
    fn an_orphan_recorded_in_no_session_is_unproven_and_so_is_what_it_starts() {
        let mut tr = Tracker::new(all_rules());
        let mut orphan_agent = running(950, 1, "/Users/dev/.local/bin/claude");
        orphan_agent.exec = false;
        let mut table = table();
        table.extend([
            orphan_agent,
            running(960, 1, "/bin/bash"),
            running(970, 960, "/usr/local/bin/long-running-tool"),
            running(971, 970, "/bin/sh"),
        ]);
        // Forked while the table was read, so replayed over it.
        tr.on_fork(t(961, 1), t(960, 2));
        tr.on_fork(t(972, 1), t(970, 2));
        tr.note_orphans([k(950, 2), k(960, 2)]);
        tr.seed(&table);
        assert!(tr.unproven(k(960, 2)), "the orphaned shell");
        assert!(tr.unproven(k(961, 1)), "its fork made meanwhile");
        assert!(tr.unproven(k(970, 2)) && tr.unproven(k(971, 2)), "what runs below it, alive at the seed");
        assert!(tr.unproven(k(972, 1)), "that program's fork made meanwhile");
        assert!(!tr.unproven(k(950, 2)), "an orphan the seed puts in a session");
        assert!(!tr.unproven(k(100, 2)), "the developer's shell");
        assert!(!tr.unproven(k(50, 2)), "a program launchd started");
        tr.on_fork(t(962, 1), t(960, 2));
        assert!(tr.unproven(k(962, 1)), "a fork since");
        tr.on_exec(&exec(t(962, 2), Some(t(962, 1)), Some(t(960, 2)), "/usr/bin/nc"));
        assert!(tr.unproven(k(962, 2)) && !tr.unproven(k(962, 1)), "what it becomes, as the same process");
        assert_eq!(tr.attribute(t(962, 2), None), None, "recorded in no session as before");
        tr.on_auth_exec(&exec(t(962, 3), Some(t(962, 2)), Some(t(960, 2)), "/bin/sh"));
        assert!(tr.unproven(k(962, 2)) && tr.unproven(k(962, 3)), "what it is about to become, and itself, which may stay as it was");
        assert!(!tr.unproven(k(962, 4)), "another image of the same pid");
        tr.on_fork(t(963, 1), t(962, 3));
        assert!(tr.unproven(k(963, 1)), "a fork of an image whose exec is still pending");
        tr.on_exec(&exec(t(962, 3), Some(t(962, 2)), Some(t(960, 2)), "/bin/sh"));
        assert!(tr.unproven(k(962, 3)) && !tr.unproven(k(962, 2)), "once the exec is applied");
        // An exec whose notice is lost, and the next, asked for or only told of.
        let (asked, told) = (t(962, 3), t(963, 1));
        for (from, ask) in [(asked, true), (told, false)] {
            let image = |n| ProcessToken { key: ProcessKey { generation: from.key.generation + n, ..from.key }, ..from };
            tr.on_auth_exec(&exec(image(1), Some(from), None, "/bin/sh"));
            if ask {
                tr.on_auth_exec(&exec(image(2), Some(image(1)), None, "/usr/bin/nc"));
                assert!(tr.unproven(image(2).key), "pending");
            }
            tr.on_exec(&exec(image(2), Some(image(1)), None, "/usr/bin/nc"));
            assert!(tr.unproven(image(2).key), "asked {ask}");
            assert!(!tr.unproven(from.key) && !tr.unproven(image(1).key), "asked {ask}: left on nothing that is gone");
            tr.on_exit(image(2).key);
            assert!(!tr.unproven(image(2).key), "gone with it");
        }
        tr.on_auth_exec(&exec(t(100, 3), Some(t(100, 2)), Some(t(1, 1)), "/bin/ls"));
        assert!(!tr.unproven(k(100, 3)), "what the developer's shell is about to become");
    }

    /// A table read while processes come and go can show a loop, or a
    /// parent it does not hold; neither stops the walk.
    #[test]
    fn a_loop_or_a_missing_parent_in_the_table_ends_the_walk() {
        let mut tr = Tracker::new(all_rules());
        let report = tr.seed(&[
            running(10, 11, "/bin/zsh"),
            running(11, 10, "/Users/dev/.local/bin/claude"),
            running(12, 12, "/bin/zsh"),
            running(13, 99, "/bin/zsh"),
        ]);
        assert_eq!(report.added, 4);
        assert!(tr.attribute(t(13, 2), None).is_none());
    }

    /// The client subscribes before the table is read, so events arrive
    /// first. Each is made again over the table, in order: none is lost,
    /// a process that exited is not added back, and one that exec'd keeps
    /// its session.
    #[test]
    fn events_before_the_seed_are_made_again_over_it() {
        let mut tr = Tracker::new(all_rules());
        let (shell, claude, bash) = (t(100, 2), t(200, 2), t(300, 2));
        // The session's shell forks, and the child runs cat: neither is
        // known yet, so live tracking finds no session.
        tr.on_fork(t(310, 1), bash);
        assert_eq!(tr.on_exec(&exec(t(310, 2), Some(t(310, 1)), Some(bash), "/bin/cat")), None);
        // Another of its processes exits.
        tr.on_exit(k(320, 2));
        // Another execs python, after the table was read.
        assert_eq!(tr.on_exec(&exec(t(330, 3), Some(t(330, 2)), Some(claude), "/usr/bin/python3")), None);
        // The developer starts a new agent.
        tr.on_fork(t(400, 1), shell);
        let new_agent = tr.on_exec(&exec(t(400, 2), Some(t(400, 1)), Some(shell), "/x/claude")).unwrap();
        // The session's shell asks to exec cat; it is not yet done.
        tr.on_fork(t(340, 1), bash);
        assert_eq!(tr.on_auth_exec(&exec(t(340, 2), Some(t(340, 1)), Some(bash), "/bin/cat")), None);
        // A fork whose parent had exited before the table was read.
        tr.on_fork(t(360, 1), t(350, 2));

        let mut orphan = running(360, 1, "/Users/dev/.local/bin/claude");
        orphan.token = t(360, 1);
        orphan.exec = false;
        let mut cat = running(310, 300, "/bin/cat");
        cat.token = t(310, 2);
        let mut asked = running(340, 300, "/bin/bash");
        asked.token = t(340, 1);
        asked.exec = false;
        let table = vec![
            running(1, 0, "/sbin/launchd"),
            running(100, 1, "/bin/zsh"),
            running(200, 100, "/Users/dev/.local/bin/claude"),
            running(300, 200, "/bin/bash"),
            cat,
            running(320, 300, "/bin/sleep"),
            running(330, 200, "/bin/zsh"),
            running(400, 100, "/x/claude"),
            asked,
            orphan,
        ];
        let report = tr.seed(&table);
        assert_eq!(report.replayed, Some(9));
        let session = |tr: &Tracker, token| tr.attribute(token, None).map(|s| s.session);
        assert_eq!(session(&tr, t(310, 2)), Some("200.2".into()), "the session's cat");
        assert_eq!(session(&tr, t(320, 2)), None, "the process that exited");
        assert_eq!(session(&tr, t(330, 3)), Some("200.2".into()), "python, inheriting across its exec");
        assert_eq!(session(&tr, t(330, 2)), None, "the image python replaced");
        assert_eq!(tr.attribute(t(400, 2), None), Some(new_agent), "the new agent, as live tracking made it");
        assert_eq!(session(&tr, t(360, 1)), Some("360.1".into()), "the table's tag, not the unknown parent's");
        // The pending exec happens: it is in the session.
        assert_eq!(
            tr.on_exec(&exec(t(340, 2), Some(t(340, 1)), Some(bash), "/bin/cat")).map(|s| s.session),
            Some("200.2".into())
        );
        // After the seed, changes are no longer kept.
        assert!(matches!(tr.seed, Seed::Done));
    }

    /// Past `MAX_KEPT` changes the seed cannot replay them, so it only adds
    /// processes no change recorded; so does a second seed.
    #[test]
    fn past_the_limit_the_seed_only_adds_what_no_event_recorded() {
        let mut tr = Tracker::new(all_rules());
        for _ in 0..=MAX_KEPT {
            tr.on_exit(k(999, 9));
        }
        tr.on_fork(t(310, 1), t(300, 2));
        let mut forked = running(310, 300, "/bin/bash");
        forked.token = t(310, 1);
        forked.exec = false;
        let table = [
            running(100, 1, "/bin/zsh"),
            running(200, 100, "/Users/dev/.local/bin/claude"),
            running(300, 200, "/bin/bash"),
            forked,
        ];
        let report = tr.seed(&table);
        assert_eq!((report.added, report.replayed), (3, None));
        assert_eq!(tr.attribute(t(300, 2), None).map(|s| s.session), Some("200.2".into()));
        assert_eq!(tr.attribute(t(310, 1), None), None, "what the event recorded stands");

        tr.on_exec(&exec(t(500, 2), None, None, "/bin/zsh"));
        let report = tr.seed(&[
            running(200, 100, "/Users/dev/.local/bin/claude"),
            running(500, 200, "/bin/zsh"),
            running(501, 200, "/bin/zsh"),
        ]);
        assert_eq!((report.added, report.replayed), (1, None));
        assert_eq!(tr.attribute(t(500, 2), None), None);
        assert_eq!(tr.attribute(t(501, 2), None).map(|s| s.session), Some("200.2".into()));
    }

    /// An image started with a `DYLD_` variable is known as such until its
    /// process execs again, when the new image is judged by its own
    /// environment; a fork copies it; an exec still pending is judged by
    /// the environment it carries; and an exit forgets it.
    #[test]
    fn an_image_started_with_dyld_variables_is_known_until_its_next_exec() {
        let mut tr = Tracker::new(rules());
        let session = tr.on_exec(&exec(t(200, 2), None, None, "/x/claude")).unwrap();
        let kubectl = "/opt/homebrew/bin/kubectl";
        let injected = Exec { dyld_env: true, ..exec(t(300, 2), Some(t(300, 1)), Some(t(200, 2)), kubectl) };
        tr.on_fork(t(300, 1), t(200, 2));
        assert!(!tr.started_with_dyld(k(300, 1)), "the agent's fork");
        assert_eq!(tr.on_auth_exec(&injected), Some(session.clone()));
        assert!(tr.started_with_dyld(k(300, 2)), "pending");
        assert!(!tr.started_with_dyld(k(300, 1)), "the image it would replace");
        tr.on_exec(&injected);
        assert!(tr.started_with_dyld(k(300, 2)));
        assert!(!tr.is_own(k(300, 2)));
        // A fork copies it; the fork's own exec, without the variable,
        // clears it.
        tr.on_fork(t(301, 1), t(300, 2));
        assert!(tr.started_with_dyld(k(301, 1)), "a fork of it");
        tr.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), "/bin/cat"));
        assert!(!tr.started_with_dyld(k(301, 2)), "the next exec");
        assert!(!tr.started_with_dyld(k(301, 1)), "the image it replaced is gone");
        // The same program started without it.
        tr.on_exec(&exec(t(302, 2), Some(t(302, 1)), Some(t(200, 2)), kubectl));
        assert!(!tr.started_with_dyld(k(302, 2)));
        // An exec with it replaces an image without it.
        tr.on_exec(&Exec { dyld_env: true, ..exec(t(302, 3), Some(t(302, 2)), Some(t(200, 2)), kubectl) });
        assert!(tr.started_with_dyld(k(302, 3)));
        tr.on_exit(k(300, 2));
        assert!(!tr.started_with_dyld(k(300, 2)), "gone at exit");
        assert!(!tr.started_with_dyld(k(999, 1)), "never recorded");
    }

    /// An image is recorded once its fork, its exec or its pending exec
    /// is seen, and not after its exit; one never recorded is attributed to
    /// its parent's session all the same, so `guardd` must look at its
    /// environment itself before it gives it any standing.
    #[test]
    fn an_image_is_recorded_once_lineage_has_seen_it() {
        let mut tr = Tracker::new(rules());
        tr.on_exec(&exec(t(200, 2), None, None, "/x/claude"));
        assert!(tr.recorded(k(200, 2)));
        tr.on_fork(t(300, 1), t(200, 2));
        assert!(tr.recorded(k(300, 1)));
        tr.on_auth_exec(&exec(t(300, 2), Some(t(300, 1)), Some(t(200, 2)), "/opt/homebrew/bin/kubectl"));
        assert!(tr.recorded(k(300, 2)), "pending");
        // An image whose exec was never seen: in the session through its
        // parent, but not recorded.
        assert!(!tr.recorded(k(400, 2)));
        assert!(tr.attribute(t(400, 2), Some(t(200, 2))).is_some());
        tr.on_exit(k(300, 1));
        assert!(!tr.recorded(k(300, 1)));
    }

    /// `placed` is the record of the image itself and nothing about its
    /// parent: it agrees with `attribute` asked of the image with no parent
    /// named, for a session's root, its fork, a script's session inside it,
    /// the developer's own fork, a pending exec, an image that ended and one
    /// never seen, and with `recorded` for every one.
    #[test]
    fn what_an_image_is_placed_in_agrees_with_what_it_is_attributed_to() {
        let mut all = rules();
        all.push(RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript });
        let mut tr = Tracker::new(all);
        let claude = t(200, 2);
        let agent = tr.on_exec(&exec(claude, Some(t(200, 1)), Some(t(100, 1)), "/Users/dev/.local/bin/claude")).expect("a session");
        tr.on_fork(t(100, 1), t(1, 1));
        tr.on_fork(t(110, 1), t(100, 1));
        tr.on_fork(t(300, 1), claude);
        tr.on_exec(&exec(t(300, 2), Some(t(300, 1)), Some(claude), "/opt/homebrew/bin/node"));
        tr.on_fork(t(400, 1), t(300, 2));
        let script = tr
            .on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(400, 2), Some(t(400, 1)), Some(t(300, 2)), "/bin/sh") })
            .expect("a script's session");
        tr.on_auth_exec(&exec(t(310, 2), Some(t(310, 1)), Some(claude), "/bin/cat"));
        tr.on_fork(t(500, 1), t(100, 1));
        tr.on_exit(k(500, 1));
        let seen = [
            (t(200, 2), Some(Some(agent.clone()))),
            (t(300, 1), None),
            (t(300, 2), Some(Some(agent.clone()))),
            (t(400, 2), Some(Some(script.clone()))),
            (t(100, 1), Some(None)),
            (t(110, 1), Some(None)),
            (t(310, 2), Some(Some(agent.clone()))),
            (t(500, 1), None),
            (t(999, 1), None),
        ];
        for (token, want) in seen {
            if token.key == k(300, 1) {
                continue;
            }
            assert_eq!(tr.placed(token.key), want, "{token}");
            assert_eq!(tr.placed(token.key).is_some(), tr.recorded(token.key), "{token}");
            assert_eq!(tr.placed(token.key).flatten(), tr.attribute(token, None), "{token}: the same as its attribute with no parent named");
        }
        // The exec replaced the fork's image, so it is gone.
        assert_eq!(tr.placed(k(300, 1)), None);
        // A parent is never asked: an image never seen is not placed by its parent's session.
        assert!(tr.attribute(t(999, 1), Some(claude)).is_some() && tr.placed(k(999, 1)).is_none());
    }

    /// The seed marks what it read in each process's environment; a
    /// process that has not exec'd since its fork carries its parent's, and
    /// one that has exec'd only its own.
    #[test]
    fn the_seed_knows_which_processes_were_started_with_dyld_variables() {
        let mut kubectl = running(300, 200, "/opt/homebrew/bin/kubectl");
        kubectl.dyld_env = true;
        let mut forked = running(301, 300, "/opt/homebrew/bin/kubectl");
        forked.exec = false;
        let table = [
            running(1, 0, "/sbin/launchd"),
            running(200, 1, "/x/claude"),
            kubectl,
            forked,
            running(302, 300, "/bin/cat"),
        ];
        let mut tr = Tracker::new(rules());
        tr.seed(&table);
        assert!(tr.started_with_dyld(k(300, 2)));
        assert!(tr.started_with_dyld(k(301, 2)), "a fork not yet exec'd");
        assert!(!tr.started_with_dyld(k(302, 2)), "an exec'd child");
        assert!(!tr.started_with_dyld(k(200, 2)), "the session's root");
        assert!(tr.attribute(t(300, 2), None).is_some(), "in the session");
    }

    /// A root rule under which exec'ing `/bin/guard-probe` starts a fresh
    /// session of its own, standing in for the probe's own, for the tests of
    /// what `root_called_by_cli` and `root_seeded` say: what matters to the
    /// checks under test is that a new root is made, not which kind.
    fn probe_rules() -> Vec<RootRule> {
        vec![RootRule { kind: AgentKind::InstallScript, matcher: Matcher::Path("/bin/guard-probe".into()) }]
    }

    /// A live exec into the probe's own path, its own parent (by the fork it
    /// came from) itself running Guard's own CLI image at that moment, is
    /// recorded as `root_called_by_cli`; the same exec is never `root_seeded`,
    /// since this tracker watched it happen live rather than reading it from an
    /// already-running table.
    #[test]
    fn root_called_by_cli_is_true_for_a_live_exec_whose_parent_is_guards_cli() {
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.on_exec(&exec(t(300, 2), None, None, "/bin/guard"));
        tr.on_fork(t(301, 1), t(300, 2));
        tr.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), "/bin/guard-probe"));
        assert!(tr.root_called_by_cli(k(301, 2)), "its own parent is guard's own CLI");
        assert!(!tr.root_seeded(k(301, 2)), "watched live, never read from the seed");
    }

    /// The same live exec, but its own parent never ran Guard's CLI, an
    /// ordinary shell instead, as a postinstall script's own child would be:
    /// never `root_called_by_cli`.
    #[test]
    fn root_called_by_cli_is_false_when_the_parent_is_not_guards_cli() {
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.on_exec(&exec(t(300, 2), None, None, "/bin/sh"));
        tr.on_fork(t(301, 1), t(300, 2));
        tr.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), "/bin/guard-probe"));
        assert!(!tr.root_called_by_cli(k(301, 2)), "its own parent is an ordinary shell, not guard");
        assert!(!tr.root_seeded(k(301, 2)));
    }

    /// The same live exec, its own parent genuinely Guard's own CLI by path,
    /// but that parent was itself started with a `DYLD_` variable, evidence of
    /// code injected into it; `root_called_by_cli` must not hold for the probe
    /// below it, since that injected code, not Guard's own CLI, is what
    /// actually called the exec.
    #[test]
    fn root_called_by_cli_is_false_when_the_cli_parent_was_itself_started_with_dyld() {
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.on_exec(&Exec { dyld_env: true, ..exec(t(300, 2), None, None, "/bin/guard") });
        tr.on_fork(t(301, 1), t(300, 2));
        tr.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), "/bin/guard-probe"));
        assert!(!tr.root_called_by_cli(k(301, 2)), "its own parent's path is guard's, but it was itself started with a DYLD_ variable");
        assert!(!tr.root_seeded(k(301, 2)));
    }

    /// The restart-reseeding route's own shape: the probe, reparented to
    /// launchd and orphaned, is read already running by the seed, with no
    /// parent the table names (launchd itself is not in it): `root_seeded`
    /// holds, and `root_called_by_cli` does not, since no parent at all is
    /// Guard's CLI.
    #[test]
    fn root_seeded_holds_for_an_orphaned_probe_the_seed_reads_already_running() {
        let table = [running(301, 1, "/bin/guard-probe")];
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.seed(&table);
        assert!(tr.root_seeded(k(301, 2)), "read already running, never watched live");
        assert!(!tr.root_called_by_cli(k(301, 2)), "no parent in the table is guard's own CLI");
    }

    /// An ordinary live exec of the probe, after the seed, is never
    /// `root_seeded`, whatever its parent is.
    #[test]
    fn root_seeded_is_false_for_a_root_made_by_a_live_exec_after_the_seed() {
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.seed(&[]);
        tr.on_exec(&exec(t(300, 2), None, None, "/bin/sh"));
        tr.on_exec(&exec(t(300, 3), Some(t(300, 2)), None, "/bin/guard-probe"));
        assert!(!tr.root_seeded(k(300, 3)));
    }

    /// Why `root_seeded` earns its place beside `root_called_by_cli`, rather
    /// than being redundant with it. If Guard's own CLI process is ALSO only
    /// ever read already running by the same seed, never watched live,
    /// `root_called_by_cli` still holds for the probe below it: the
    /// parent's own path matches at seed time regardless of whether
    /// either process's exec was ever actually seen happening. Only
    /// `root_seeded` tells this case apart from the genuine, live-rooted
    /// run, which is why the probing tripwire's own exemption must
    /// require both, not `root_called_by_cli` alone.
    #[test]
    fn root_called_by_cli_can_hold_from_the_seed_too_which_is_why_root_seeded_is_also_needed() {
        let table = [running(1, 0, "/sbin/launchd"), running(300, 1, "/bin/guard"), running(301, 300, "/bin/guard-probe")];
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.seed(&table);
        assert!(tr.root_called_by_cli(k(301, 2)), "the parent read by the seed is guard's own CLI");
        assert!(tr.root_seeded(k(301, 2)), "but neither process's root was ever watched live");
    }

    /// The same seed-read shape, but the table shows the CLI parent itself
    /// carrying a `DYLD_` variable in its own environment right now;
    /// `root_called_by_cli` must not hold, the same hardening as the live-exec
    /// case, read from the table instead of watched live.
    #[test]
    fn root_called_by_cli_is_false_from_the_seed_too_when_the_cli_parent_carries_dyld() {
        let mut guard = running(300, 1, "/bin/guard");
        guard.dyld_env = true;
        let table = [running(1, 0, "/sbin/launchd"), guard, running(301, 300, "/bin/guard-probe")];
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.seed(&table);
        assert!(!tr.root_called_by_cli(k(301, 2)), "the parent's path is guard's, but it is carrying a DYLD_ variable right now");
        assert!(tr.root_seeded(k(301, 2)));
    }

    /// A root watched live BEFORE the first seed ever runs is queued for replay
    /// the same as any other change (`Tracker::keep`, read while
    /// `Seed::Waiting`). The seed's own table scan runs first, and since
    /// `procs` is cleared right before it, it reads the very same,
    /// still-running process as a FRESH discovery and marks it seeded; the
    /// queued change, replayed right after, is this tracker's only chance to
    /// correct that, since it alone reflects what the live exec actually
    /// showed.
    #[test]
    fn a_root_watched_live_before_the_first_seed_is_not_left_seeded_once_it_fires() {
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        // Watched live, in the window before the first seed ever runs
        // (every tracker starts `Seed::Waiting`), so both of these are
        // queued for replay as well as applied at once.
        tr.on_exec(&exec(t(300, 2), None, None, "/bin/guard"));
        tr.on_fork(t(301, 1), t(300, 2));
        tr.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), "/bin/guard-probe"));
        assert!(!tr.root_seeded(k(301, 2)), "watched live, before any seed");
        assert!(tr.root_called_by_cli(k(301, 2)));
        // The seed now fires, reading the very same two processes still
        // running, neither having exec'd again since.
        let table = [running(1, 0, "/sbin/launchd"), running(300, 1, "/bin/guard"), running(301, 300, "/bin/guard-probe")];
        tr.seed(&table);
        assert!(!tr.root_seeded(k(301, 2)), "the replay's own live fact must win over the seed's table scan");
        assert!(tr.root_called_by_cli(k(301, 2)), "unaffected: recorded once at the live exec, never erased");
    }

    /// The facts are per-image, not per-pid: a pid reused for an unrelated
    /// process, after the one that made it a root has exited, is recorded as
    /// neither.
    #[test]
    fn root_facts_are_forgotten_once_the_image_that_earned_them_exits() {
        let mut tr = Tracker::new(probe_rules()).with_cli_path("/bin/guard");
        tr.on_exec(&exec(t(300, 2), None, None, "/bin/guard"));
        tr.on_fork(t(301, 1), t(300, 2));
        tr.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), "/bin/guard-probe"));
        assert!(tr.root_called_by_cli(k(301, 2)));
        tr.on_exit(k(301, 2));
        assert!(!tr.root_called_by_cli(k(301, 2)), "forgotten once the root process that earned it exits");
    }

    /// An exec of one of Apple's programs, by its signing identifier.
    fn apple<'a>(token: ProcessToken, prior: Option<ProcessToken>, parent: Option<ProcessToken>, path: &'a str, id: &'a str) -> Exec<'a> {
        Exec { signing_id: Some(id), platform: true, ..exec(token, prior, parent, path) }
    }

    /// A process of root's, as sshd and sshd-session's first process are,
    /// with no audit user yet.
    fn root(pid: u32, ver: u32) -> ProcessToken {
        ProcessToken::from_fields([u32::MAX, 0, 0, 0, 0, pid, 100_001, ver])
    }

    /// A process running as `uid`, in an SSH login's audit session.
    fn as_uid(uid: u32, pid: u32, ver: u32) -> ProcessToken {
        ProcessToken::from_fields([uid, uid, 20, uid, 20, pid, 100_109, ver])
    }

    /// The chain an SSH login made on macOS 26 and 27, up to sshd-session:
    /// launchd's child runs xpcproxy, sshd-keygen-wrapper, sshd and
    /// sshd-session in one process, every one as root. Returns sshd-session's
    /// image.
    fn to_sshd_session(tr: &mut Tracker) -> ProcessToken {
        let launchd = root(1, 7);
        tr.on_fork(root(2363, 5220), launchd);
        tr.on_exec(&apple(root(2363, 5221), Some(root(2363, 5220)), Some(launchd), "/usr/libexec/xpcproxy", "com.apple.xpc.proxy"));
        tr.on_exec(&apple(root(2363, 5222), Some(root(2363, 5221)), Some(launchd), "/usr/libexec/sshd-keygen-wrapper", "com.apple.sshd-keygen-wrapper"));
        tr.on_exec(&apple(root(2363, 5223), Some(root(2363, 5222)), Some(launchd), "/usr/sbin/sshd", "com.apple.sshd"));
        tr.on_fork(root(2364, 5224), root(2363, 5223));
        assert_eq!(tr.on_exec(&apple(root(2363, 5225), Some(root(2363, 5223)), Some(launchd), "/usr/libexec/sshd-session", "com.apple.sshd-session")), None);
        root(2363, 5225)
    }

    /// The fork of sshd-session about to run a login's shell, given the
    /// session that made the login, passes it to the shell and to what that
    /// runs, whether or not the switch had the login a session of its own.
    #[test]
    fn a_login_given_the_session_that_made_it_keeps_it_through_its_shell() {
        for on in [true, false] {
            let handlers = if on { vec![sshd()] } else { Vec::new() };
            let mut tr = Tracker::with_handlers(rules(), handlers);
            tr.seed(&[]);
            let tag = tr.on_exec(&exec(t(200, 2), None, None, "/x/claude"));
            assert!(tag.is_some());
            let session = to_sshd_session(&mut tr);
            tr.on_fork(root(2369, 5235), session);
            let account = as_uid(501, 2369, 5235);
            let fork = as_uid(501, 2370, 5236);
            tr.on_fork(fork, account);
            assert!(tr.retag(fork.key, tag.clone()));
            let shell = as_uid(501, 2370, 5237);
            let run = apple(shell, Some(fork), Some(account), "/bin/zsh", "com.apple.zsh");
            assert_eq!(tr.on_auth_exec(&run), tag, "switch {on}");
            assert_eq!(tr.on_exec(&run), tag, "switch {on}");
            let child = as_uid(501, 2371, 5238);
            assert_eq!(tr.on_fork(child, shell), tag, "switch {on}");
            assert_ne!(tr.attribute(account, None), tag, "sshd's own process is not moved");
        }
    }

    /// With the remote switch on, a login is a session whose root is
    /// sshd-session's own process for the account: the fork that takes the
    /// account's identity once the login is made and serves its channels,
    /// forwarding among them. It is judged from the first event it makes as the
    /// account, so a login that runs no program, only forwarding, is a session
    /// too, and the shell its fork runs, and what that runs, are in its
    /// session. sshd-session's first process, which stays root, and sshd-auth,
    /// run as sshd's own account, are sshd's own code and in none. With the
    /// switch off, the same chain is in no session at all.
    #[test]
    fn a_logins_own_sshd_process_is_its_root_and_sshds_own_code_is_none() {
        for on in [true, false] {
            let mut tr = if on { Tracker::with_handlers(Vec::new(), vec![sshd()]) } else { Tracker::new(Vec::new()) };
            let session = to_sshd_session(&mut tr);
            assert_eq!(tr.marked(session.key), on.then_some(AgentKind::Remote), "sshd-session is marked");
            assert_eq!(tr.marked(k(2363, 5223)), None, "sshd is not");
            // Before the login: a fork runs sshd-auth, which takes sshd's
            // own account, `_sshd`.
            assert_eq!(tr.on_fork(root(2366, 5228), session), None);
            assert_eq!(tr.on_exec(&apple(root(2366, 5229), Some(root(2366, 5228)), Some(session), "/usr/libexec/sshd-auth", "com.apple.sshd-auth")), None);
            assert_eq!(tr.attribute(as_uid(75, 2366, 5229), None), None, "sshd-auth, as sshd's own account");
            assert_eq!(tr.marked(k(2366, 5229)), on.then_some(AgentKind::Remote));
            // After it: a fork, root until it takes the account's identity.
            assert_eq!(tr.on_fork(root(2369, 5235), session), None);
            assert_eq!(tr.attribute(root(2369, 5235), None), None, "still root");
            let account = as_uid(501, 2369, 5235);
            let early = tr.attribute(account, Some(session));
            if !on {
                assert_eq!(early, None);
                assert_eq!(tr.on_fork(as_uid(501, 2370, 5236), account), None);
                assert_eq!(tr.on_exec(&apple(as_uid(501, 2370, 5237), Some(as_uid(501, 2370, 5236)), Some(account), "/bin/zsh", "com.apple.zsh")), None);
                assert!(tr.marks.is_empty(), "nothing is marked with the switch off");
                continue;
            }
            let login = early.expect("sshd's process for the account is judged as the login's");
            assert_eq!((login.kind, login.session.as_str(), login.root_token, login.outer.clone()), (AgentKind::Remote, "2369.5235", account, None));
            // Its fork, and the shell that runs: in the login's session,
            // and the process is recorded as the root.
            assert_eq!(tr.on_fork(as_uid(501, 2370, 5236), account), Some(login.clone()));
            assert_eq!(tr.attribute(account, None), Some(login.clone()));
            assert_eq!(tr.marked(k(2369, 5235)), None, "a root is in a session, not marked");
            let shell = tr.on_exec(&apple(as_uid(501, 2370, 5237), Some(as_uid(501, 2370, 5236)), Some(account), "/bin/zsh", "com.apple.zsh"));
            assert_eq!(shell, Some(login.clone()));
            let ran = tr.on_exec(&apple(as_uid(501, 2370, 5238), Some(as_uid(501, 2370, 5237)), Some(account), "/usr/bin/true", "com.apple.true"));
            assert_eq!(ran, Some(login.clone()));
            // A second login, one that asks only for forwarding and runs no
            // program: a session of its own, judged by what its process
            // does, and so is a process it started that was not recorded.
            tr.on_fork(root(2380, 5260), session);
            let fwd = tr.attribute(as_uid(501, 2380, 5260), None).expect("a forwarding-only login is a session");
            assert_eq!((fwd.kind, fwd.session.as_str()), (AgentKind::Remote, "2380.5260"));
            assert_eq!(tr.attribute(as_uid(501, 2390, 1), Some(as_uid(501, 2380, 5260))), Some(fwd));
            // sshd-session's first process, now carrying the login's audit
            // user but still root, and sshd-auth stay in none.
            assert_eq!(tr.attribute(ProcessToken::from_fields([501, 0, 0, 0, 0, 2363, 100_109, 5225]), Some(root(1, 7))), None);
            assert_eq!(tr.attribute(as_uid(75, 2366, 5229), None), None);
            // Its marks go with its exit.
            tr.on_exit(k(2366, 5229));
            assert_eq!(tr.marked(k(2366, 5229)), None);
        }
    }

    /// Only Apple's own sshd-session is marked: an ad hoc build that calls
    /// itself the same is not, nor one that only shares its path.
    #[test]
    fn a_handler_named_by_platform_identity_is_not_marked_by_a_copy() {
        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd()]);
        let copy = Exec { signing_id: Some("com.apple.sshd-session"), ..exec(t(500, 2), Some(t(500, 1)), Some(t(1, 7)), "/tmp/sshd-session") };
        tr.on_fork(t(500, 1), t(1, 7));
        tr.on_exec(&copy);
        assert_eq!(tr.marked(k(500, 2)), None);
        tr.on_fork(t(501, 1), t(1, 7));
        tr.on_exec(&exec(t(501, 2), Some(t(501, 1)), Some(t(1, 7)), "/usr/libexec/sshd-session"));
        assert_eq!(tr.marked(k(501, 2)), None);
        // Its child is the developer's own, in no session.
        tr.on_fork(t(502, 1), t(500, 2));
        assert_eq!(tr.on_exec(&exec(t(502, 2), Some(t(502, 1)), Some(t(500, 2)), "/bin/zsh")), None);
    }

    /// A Linux token: its key alone, no users, as `linux-client` makes
    /// every one (they are not read from `/proc`).
    fn lx(pid: u32, ver: u32) -> ProcessToken {
        ProcessToken { key: ProcessKey { pid, generation: ver }, users: model::Users::default() }
    }

    const SSHD: &str = "/usr/sbin/sshd";

    /// Up to a connection's monitor on Ubuntu 24.04, as recorded there: systemd
    /// starts the listener, `/usr/sbin/sshd`, as root; for each connection the
    /// listener forks, and the fork executes sshd again, the monitor, root,
    /// in no login yet. Linux's tokens carry no users. Returns the monitor.
    fn to_linux_monitor(tr: &mut Tracker, listener: u32, monitor: u32) -> ProcessToken {
        let systemd = lx(1, 1);
        if tr.lookup(k(listener, 2)).is_none() {
            tr.on_fork(lx(listener, 1), systemd);
            tr.on_exec_as(&exec(lx(listener, 2), Some(lx(listener, 1)), Some(systemd), SSHD), Some(Account::Root));
        }
        tr.on_fork(lx(monitor, 1), lx(listener, 2));
        assert_eq!(tr.on_exec_as(&exec(lx(monitor, 2), Some(lx(monitor, 1)), Some(lx(listener, 2)), SSHD), Some(Account::Root)), None);
        lx(monitor, 2)
    }

    /// With the switch off nothing Linux reports changes anything: no
    /// handler, no mark, and a change of account or an exec's account
    /// alters no tag; the tracker is the one `Tracker::new` makes, and a
    /// twin given the plain calls agrees with it at every step.
    #[test]
    fn with_the_remote_switch_off_linuxs_reports_change_nothing() {
        let (mut off, mut twin) = (Tracker::new(rules()), Tracker::new(rules()));
        for tr in [&mut off, &mut twin] {
            tr.on_fork(lx(100, 1), lx(1, 1));
            tr.on_exec(&exec(lx(100, 2), Some(lx(100, 1)), Some(lx(1, 1)), SSHD));
            tr.on_fork(lx(200, 1), lx(100, 2));
            tr.on_exec(&exec(lx(200, 2), Some(lx(200, 1)), Some(lx(100, 2)), SSHD));
            tr.on_fork(lx(210, 1), lx(200, 2));
        }
        assert_eq!(off.on_account(lx(210, 1), Account::User(1003)), None);
        assert_eq!(off.on_account(lx(200, 2), Account::User(1003)), None);
        off.on_fork(lx(211, 1), lx(210, 1));
        twin.on_fork(lx(211, 1), lx(210, 1));
        for (account, pid) in [(Some(Account::User(1003)), 211), (Some(Account::Root), 212), (Some(Account::RootLogin), 213), (None, 214)] {
            if pid != 211 {
                off.on_fork(lx(pid, 1), lx(200, 2));
                twin.on_fork(lx(pid, 1), lx(200, 2));
            }
            let a = off.on_exec_as(&exec(lx(pid, 2), Some(lx(pid, 1)), Some(lx(200, 2)), "/usr/bin/bash"), account);
            let b = twin.on_exec(&exec(lx(pid, 2), Some(lx(pid, 1)), Some(lx(200, 2)), "/usr/bin/bash"));
            assert_eq!((a.clone(), a), (None, b));
        }
        let claude = off.on_exec_as(&exec(lx(211, 3), Some(lx(211, 2)), Some(lx(210, 1)), "/opt/claude"), Some(Account::User(1003)));
        assert_eq!(claude.map(|c| c.kind), Some(AgentKind::ClaudeCode), "an agent's own session, as before");
        assert!(off.marks.is_empty() && off.handlers.is_empty());
        for pid in [100, 200, 210] {
            assert_eq!(off.marked(k(pid, 2)), None);
        }
        assert!(matches!(&off.seed, Seed::Waiting(kept) if kept.iter().all(|c| !matches!(c, Change::Account { .. }))), "no change of account is kept");
    }

    /// With the remote switch on, on Linux: a login's root is sshd's own
    /// process for the login, the monitor's fork, once it runs as the
    /// account, real and effective, which Linux reports apart from its
    /// tokens. Its forks, the shell one runs and an `internal-sftp` that
    /// executes nothing, are in its session, and an agent's root below it
    /// starts a session of its own inside the login's. The listener and
    /// the monitor, root, and the pre-authentication child, which runs as
    /// sshd's own account and which Linux does not report, are sshd's own
    /// code, in none; so is what PAM runs for the monitor as root before
    /// the login's process exists. A
    /// login whose change of account was lost has the first program its
    /// process's fork runs as the account for its root; a login as root,
    /// known by its login user ID, has each program the monitor runs.
    #[test]
    fn on_linux_a_logins_own_sshd_process_is_its_root_once_it_runs_as_the_account() {
        let mut tr = Tracker::with_handlers(rules(), vec![sshd_on_linux()]);
        tr.seed(&[]);
        let monitor = to_linux_monitor(&mut tr, 100, 200);
        assert_eq!(tr.marked(k(100, 2)), Some(AgentKind::Remote), "the listener");
        assert_eq!(tr.marked(monitor.key), Some(AgentKind::Remote));
        // The pre-authentication child: a fork that takes sshd's account.
        assert_eq!(tr.on_fork(lx(201, 1), monitor), None);
        assert_eq!(tr.attribute(lx(201, 1), None), None);
        // PAM's own work for the monitor, as root, before the login: the
        // message of the day's shell and what it runs, in no session, and
        // no longer marked.
        tr.on_fork(lx(202, 1), monitor);
        assert_eq!(tr.on_exec_as(&exec(lx(202, 2), Some(lx(202, 1)), Some(monitor), "/usr/bin/dash"), Some(Account::Root)), None);
        assert_eq!(tr.marked(k(202, 2)), None);
        tr.on_fork(lx(203, 1), lx(202, 2));
        assert_eq!(tr.on_exec_as(&exec(lx(203, 2), Some(lx(203, 1)), Some(lx(202, 2)), "/usr/bin/run-parts"), Some(Account::Root)), None);
        // The login's own process: still root, in none, until it runs as
        // the account; then its login's root.
        assert_eq!(tr.on_fork(lx(210, 1), monitor), None);
        assert_eq!(tr.attribute(lx(210, 1), None), None);
        let login = tr.on_account(lx(210, 1), Account::User(1003)).expect("its login's root");
        assert_eq!((login.kind, login.session.as_str(), login.root_token, login.outer.clone()), (AgentKind::Remote, "210.1", lx(210, 1), None));
        assert_eq!(tr.attribute(lx(210, 1), None), Some(login.clone()));
        assert_eq!(tr.marked(k(210, 1)), None, "a root is in a session, not marked");
        assert_eq!(tr.on_account(lx(210, 1), Account::User(1003)), None, "made once");
        // internal-sftp: a fork that executes nothing.
        assert_eq!(tr.on_fork(lx(212, 1), lx(210, 1)), Some(login.clone()));
        // The shell, and an agent it starts: a session of its own whose
        // outer session is the login.
        assert_eq!(tr.on_fork(lx(211, 1), lx(210, 1)), Some(login.clone()));
        assert_eq!(tr.on_exec_as(&exec(lx(211, 2), Some(lx(211, 1)), Some(lx(210, 1)), "/usr/bin/bash"), None), Some(login.clone()));
        tr.on_fork(lx(220, 1), lx(211, 2));
        let agent = tr.on_exec(&exec(lx(220, 2), Some(lx(220, 1)), Some(lx(211, 2)), "/opt/claude")).expect("an agent's session");
        assert_eq!((agent.kind, agent.outer.map(|o| o.session)), (AgentKind::ClaudeCode, Some(login.session.clone())));
        // The monitor and the listener stay in none.
        for root in [monitor, lx(100, 2), lx(201, 1)] {
            assert_eq!(tr.attribute(root, None), None);
        }
        // A second login whose change of account was lost: the first
        // program its process's fork runs as the account is its root.
        let second = to_linux_monitor(&mut tr, 100, 300);
        tr.on_fork(lx(310, 1), second);
        tr.on_fork(lx(311, 1), lx(310, 1));
        assert_eq!(tr.attribute(lx(311, 1), None), None);
        let shell = tr.on_exec_as(&exec(lx(311, 2), Some(lx(311, 1)), Some(lx(310, 1)), "/usr/bin/bash"), Some(Account::User(1003))).expect("a root");
        assert_eq!((shell.kind, shell.root_token), (AgentKind::Remote, lx(311, 2)));
        // A login as root: each program the monitor runs is a root.
        let root_login = to_linux_monitor(&mut tr, 100, 400);
        tr.on_fork(lx(402, 1), root_login);
        let as_root = tr.on_exec_as(&exec(lx(402, 2), Some(lx(402, 1)), Some(root_login), "/usr/bin/bash"), Some(Account::RootLogin)).expect("a root");
        assert_eq!((as_root.kind, as_root.root_token), (AgentKind::Remote, lx(402, 2)));
        // A program that is not sshd's own, run as an account, is no
        // handler's: a copy of sshd's file elsewhere marks nothing.
        tr.on_fork(lx(500, 1), lx(1, 1));
        tr.on_exec_as(&exec(lx(500, 2), Some(lx(500, 1)), Some(lx(1, 1)), "/tmp/sshd"), Some(Account::User(1003)));
        assert_eq!(tr.marked(k(500, 2)), None);
        assert_eq!(tr.on_account(lx(500, 2), Account::User(1003)), None);
    }

    /// At the seed, Linux reads who each process runs as: a login's own
    /// sshd process running as its account is its root, and what it runs is
    /// in its session; the listener, the monitor and a pre-authentication
    /// child, whose account Linux does not give, are in none; what PAM runs
    /// as root in no login is in none; a login as root's shell is a root.
    /// A change of account made before the seed is made again over it. A fork
    /// of sshd's monitor that takes another account for a helper, as an
    /// `AuthorizedKeysCommand` runs as its own account before any login, is no
    /// login's root, and what it executes starts no session and is no longer
    /// marked, as root's work in no login.
    #[test]
    fn on_linux_a_helper_sshd_runs_as_another_account_is_no_root() {
        let mut tr = Tracker::with_handlers(rules(), vec![sshd_on_linux()]);
        tr.seed(&[]);
        let monitor = to_linux_monitor(&mut tr, 100, 200);
        tr.on_fork(lx(205, 1), monitor);
        assert_eq!(tr.on_account(lx(205, 1), Account::Helper), None, "no root");
        assert_eq!(tr.on_exec_as(&exec(lx(205, 2), Some(lx(205, 1)), Some(monitor), "/usr/bin/true"), Some(Account::Helper)), None);
        assert_eq!(tr.marked(k(205, 2)), None, "no longer marked");
        assert_eq!(tr.attribute(lx(205, 2), None), None);
        // The login after it is still a session.
        tr.on_fork(lx(210, 1), monitor);
        assert!(tr.on_account(lx(210, 1), Account::User(1003)).is_some());
    }

    #[test]
    fn on_linux_the_seed_finds_a_logins_root_by_its_account() {
        let r = |pid: u32, ppid: u32, path: &str, account: Option<Account>| Running { account, token: lx(pid, 2), ..running(pid, ppid, path) };
        let table = [
            r(1, 0, "/usr/lib/systemd/systemd", Some(Account::Root)),
            r(100, 1, SSHD, Some(Account::Root)),
            r(200, 100, SSHD, Some(Account::Root)),
            r(201, 200, SSHD, None),
            r(202, 200, "/usr/bin/dash", Some(Account::Root)),
            r(210, 200, SSHD, Some(Account::User(1003))),
            r(211, 210, "/usr/bin/bash", Some(Account::User(1003))),
            r(400, 100, SSHD, Some(Account::RootLogin)),
            r(402, 400, "/usr/bin/bash", Some(Account::RootLogin)),
        ];
        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd_on_linux()]);
        tr.seed(&table);
        let login = tr.attribute(lx(210, 2), None).expect("the login's own process is its root");
        assert_eq!((login.kind, login.root_token), (AgentKind::Remote, lx(210, 2)));
        assert_eq!(tr.attribute(lx(211, 2), None), Some(login));
        for pid in [1, 100, 200, 201, 202] {
            assert_eq!(tr.attribute(lx(pid, 2), None), None, "{pid}");
        }
        let as_root = tr.attribute(lx(402, 2), None).expect("a login as root's shell");
        assert_eq!(as_root.root_token, lx(402, 2));
        // With the switch off, the same table is in no session.
        let mut off = Tracker::new(Vec::new());
        off.seed(&table);
        assert!((1..=500).all(|p| off.attribute(lx(p, 2), None).is_none()));
        // Before the seed: a change of account kept and made again.
        let mut early = Tracker::with_handlers(Vec::new(), vec![sshd_on_linux()]);
        let before = [r(1, 0, "/usr/lib/systemd/systemd", None), r(100, 1, SSHD, Some(Account::Root)), r(200, 100, SSHD, Some(Account::Root)), r(210, 200, SSHD, Some(Account::Root))];
        assert_eq!(early.on_account(lx(210, 2), Account::User(1003)), None, "nothing known yet");
        early.seed(&before);
        assert_eq!(early.attribute(lx(210, 2), None).map(|l| l.root_token), Some(lx(210, 2)), "made again over the table");
    }

    /// Inside a remote login's session, an agent's root starts a session of
    /// its own, as it would at the Mac, and so does the self-test's probe;
    /// an install script is a script's session inside the login's; any
    /// other program stays in the login's session.
    #[test]
    fn inside_a_remote_login_an_agent_starts_its_own_session_and_a_script_nests() {
        let mut rules = all_rules();
        rules.push(RootRule { kind: AgentKind::SelfTest, matcher: Matcher::Path("/opt/guard/guard-probe".into()) });
        let mut tr = Tracker::with_handlers(rules, vec![sshd()]);
        let session = to_sshd_session(&mut tr);
        tr.on_fork(t(600, 1), session);
        let login = tr.on_exec(&apple(t(600, 2), Some(t(600, 1)), Some(session), "/bin/zsh", "com.apple.zsh")).unwrap();
        tr.on_fork(t(601, 1), t(600, 2));
        let agent = tr.on_exec(&exec(t(601, 2), Some(t(601, 1)), Some(t(600, 2)), "/Users/dev/.local/bin/claude")).unwrap();
        // Its outer session is the login, so it is held by the stricter of both
        // profiles.
        let in_login = Some(Outer { kind: AgentKind::Remote, session: login.session.clone(), outside: None });
        assert_eq!((agent.kind, agent.session.as_str(), agent.outer.clone()), (AgentKind::ClaudeCode, "601.2", in_login.clone()));
        assert!(!agent.profile().exception && !agent.profile().pause);
        // What the agent runs is in the agent's session, as at the Mac.
        tr.on_fork(t(602, 1), t(601, 2));
        assert_eq!(tr.on_exec(&exec(t(602, 2), Some(t(602, 1)), Some(t(601, 2)), "/bin/cat")), Some(agent.clone()));
        // A script inside that agent's session has the agent's as its outer
        // session and the login further out, so it is held by the stricter of
        // its own profile and the login's too, two deep as one deep.
        tr.on_fork(t(606, 1), t(601, 2));
        let deep = tr
            .on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(606, 2), Some(t(606, 1)), Some(t(601, 2)), "/bin/sh") })
            .unwrap();
        assert_eq!(deep.outer, Some(Outer { kind: AgentKind::ClaudeCode, session: "601.2".into(), outside: Some(AgentKind::Remote) }));
        assert_eq!(deep.profile(), AgentKind::InstallScript.profile().stricter(AgentKind::Remote.profile()));
        assert!(deep.profile().asking_refused && deep.profile().counted_without_project && !deep.profile().builds_in_project);
        tr.on_fork(t(603, 1), t(600, 2));
        let probe = tr.on_exec(&exec(t(603, 2), Some(t(603, 1)), Some(t(600, 2)), "/opt/guard/guard-probe")).unwrap();
        assert_eq!((probe.kind, probe.outer), (AgentKind::SelfTest, in_login));
        tr.on_fork(t(604, 1), t(600, 2));
        let script = tr
            .on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(604, 2), Some(t(604, 1)), Some(t(600, 2)), "/bin/sh") })
            .unwrap();
        assert_eq!(script.kind, AgentKind::InstallScript);
        assert_eq!(script.outer, Some(Outer { kind: AgentKind::Remote, session: login.session.clone(), outside: None }));
        tr.on_fork(t(605, 1), t(600, 2));
        assert_eq!(tr.on_exec(&exec(t(605, 2), Some(t(605, 1)), Some(t(600, 2)), "/usr/bin/git")), Some(login));
        // An agent started directly by the login's marked sshd process, with no
        // shell between, is the login's remote session, not an agent's session
        // with no outer one.
        tr.on_fork(t(610, 1), session);
        let direct = tr.on_exec(&exec(t(610, 2), Some(t(610, 1)), Some(session), "/Users/dev/.local/bin/claude")).unwrap();
        assert_eq!((direct.kind, direct.outer), (AgentKind::Remote, None));
    }

    /// Lineage keeps the session around a session while a session inside it
    /// runs, though none of its own processes is left, so a chain from the
    /// innermost reaches the outermost; and forgets it once nothing inside it
    /// runs.
    #[test]
    fn the_session_around_a_session_is_kept_while_a_session_inside_it_runs() {
        let mut tr = Tracker::with_handlers(all_rules(), vec![sshd()]);
        let session = to_sshd_session(&mut tr);
        tr.on_fork(t(600, 1), session);
        let login = tr.on_exec(&apple(t(600, 2), Some(t(600, 1)), Some(session), "/bin/zsh", "com.apple.zsh")).unwrap();
        tr.on_fork(t(601, 1), t(600, 2));
        let agent = tr.on_exec(&exec(t(601, 2), Some(t(601, 1)), Some(t(600, 2)), "/Users/dev/.local/bin/claude")).unwrap();
        tr.on_fork(t(606, 1), t(601, 2));
        let script = tr
            .on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(606, 2), Some(t(606, 1)), Some(t(601, 2)), "/bin/sh") })
            .unwrap();
        assert_eq!(script.outer.as_ref().map(|o| o.session.as_str()), Some(agent.session.as_str()));
        // Every process of the agent's own ends; its script runs on.
        tr.on_exit(t(601, 2).key);
        assert!(tr.members(&agent.session).iter().all(|k| k.pid == 606), "only its script's left");
        assert_eq!(tr.outer_of(&script.session).map(|o| o.session), Some(agent.session.clone()));
        assert_eq!(tr.outer_of(&agent.session).map(|o| o.session), Some(login.session.clone()), "the agent's login, though none of the agent's own runs");
        // Once nothing inside it runs, forgotten.
        tr.on_exit(t(606, 2).key);
        tr.on_exit(t(606, 1).key);
        let now = std::time::Instant::now();
        tr.forget_ended_outers_at(now);
        tr.forget_ended_outers_at(now + OUTER_GRACE + std::time::Duration::from_secs(1));
        assert_eq!(tr.outer_of(&agent.session), None, "nothing of it is left");
        assert_eq!(tr.outer_of(&script.session), None);
        // However many sessions come and go, the record stays bounded.
        tr.on_fork(t(700, 1), t(600, 2));
        tr.on_exec(&exec(t(700, 2), Some(t(700, 1)), Some(t(600, 2)), "/Users/dev/.local/bin/claude")).unwrap();
        for pid in 1_000..5_000 {
            tr.on_fork(t(pid, 1), t(700, 2));
            tr.on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(pid, 2), Some(t(pid, 1)), Some(t(700, 2)), "/bin/sh") });
            tr.on_exit(t(pid, 2).key);
        }
        assert!(tr.outers.len() <= OUTERS_MOST, "{} kept", tr.outers.len());
        tr.forget_ended_outers_at(std::time::Instant::now() + OUTER_GRACE + std::time::Duration::from_secs(1));
        tr.forget_ended_outers_at(std::time::Instant::now() + 2 * OUTER_GRACE + std::time::Duration::from_secs(2));
        assert!(tr.outers.len() <= 2, "past the grace, the ended forgotten: {} kept", tr.outers.len());
    }

    /// A forget a session forces, by starting enough sessions, keeps the note
    /// of a session nothing of which runs for a grace, so a charge that comes
    /// after its last process has ended, as Linux's of a place past the budget
    /// does, still reaches the outermost; past the grace it is forgotten.
    #[test]
    fn a_forced_forget_keeps_an_ended_sessions_outer_for_a_grace() {
        let mut tr = Tracker::with_handlers(all_rules(), vec![sshd()]);
        let session = to_sshd_session(&mut tr);
        tr.on_fork(t(600, 1), session);
        let login = tr.on_exec(&apple(t(600, 2), Some(t(600, 1)), Some(session), "/bin/zsh", "com.apple.zsh")).unwrap();
        tr.on_fork(t(601, 1), t(600, 2));
        let agent = tr.on_exec(&exec(t(601, 2), Some(t(601, 1)), Some(t(600, 2)), "/Users/dev/.local/bin/claude")).unwrap();
        tr.on_fork(t(606, 1), t(601, 2));
        tr.on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(606, 2), Some(t(606, 1)), Some(t(601, 2)), "/bin/sh") }).unwrap();
        for key in [t(606, 2).key, t(606, 1).key, t(601, 2).key] {
            tr.on_exit(key);
        }
        let now = std::time::Instant::now();
        tr.forget_ended_outers_at(now);
        assert_eq!(tr.outer_of(&agent.session).map(|o| o.session), Some(login.session.clone()), "kept for the grace");
        tr.forget_ended_outers_at(now + OUTER_GRACE + std::time::Duration::from_secs(1));
        assert_eq!(tr.outer_of(&agent.session), None, "forgotten past it");
    }

    /// A content handler's own helper keeps its mark and is in no session;
    /// a child on its list is in none and unmarked; anything else it runs,
    /// directly or through a fork, is a root; and a marked process that
    /// AUTH_EXEC saw first carries its mark to the commit.
    #[test]
    fn a_handlers_helper_keeps_its_mark_and_a_known_child_is_no_root() {
        let viewer = Handler {
            kind: AgentKind::Content,
            own: vec![Matcher::Path("/Applications/V.app/Contents/MacOS/V".into()), Matcher::Path("/Applications/V.app/Contents/Helpers/H".into())],
            children: vec![Matcher::Path("/usr/local/bin/host".into())],
            judged: Vec::new(),
            chains: false,
            mediates: false,
        };
        let mut tr = Tracker::with_handlers(Vec::new(), vec![viewer]);
        let launchd = t(1, 7);
        tr.on_fork(t(700, 1), launchd);
        tr.on_auth_exec(&exec(t(700, 2), Some(t(700, 1)), Some(launchd), "/Applications/V.app/Contents/MacOS/V"));
        assert!(tr.marked(k(700, 2)).is_some(), "pending, it is marked already");
        assert_eq!(tr.on_exec(&exec(t(700, 2), Some(t(700, 1)), Some(launchd), "/Applications/V.app/Contents/MacOS/V")), None);
        assert!(tr.marked(k(700, 2)).is_some());
        tr.on_fork(t(701, 1), t(700, 2));
        assert_eq!(tr.on_exec(&exec(t(701, 2), Some(t(701, 1)), Some(t(700, 2)), "/Applications/V.app/Contents/Helpers/H")), None);
        assert!(tr.marked(k(701, 2)).is_some(), "its helper keeps the mark");
        tr.on_fork(t(702, 1), t(700, 2));
        assert_eq!(tr.on_exec(&exec(t(702, 2), Some(t(702, 1)), Some(t(700, 2)), "/usr/local/bin/host")), None);
        // A known child is in no session but keeps its handler's mark, so what
        // it runs that is not on the lists is a root, and it is no way out.
        assert_eq!(tr.marked(k(702, 2)), Some(AgentKind::Content), "a known child keeps the mark");
        tr.on_fork(t(703, 1), t(702, 2));
        let run = tr.on_exec(&exec(t(703, 2), Some(t(703, 1)), Some(t(702, 2)), "/bin/sh")).expect("what it runs is a root");
        assert_eq!((run.kind, run.session.as_str()), (AgentKind::Content, "703.2"));
        // The helper's own child, and the handler's, are roots.
        tr.on_fork(t(704, 1), t(701, 2));
        let a = tr.on_exec(&exec(t(704, 2), Some(t(704, 1)), Some(t(701, 2)), "/bin/sh")).expect("a root");
        assert_eq!((a.kind, a.session.as_str()), (AgentKind::Content, "704.2"));
        let b = tr.on_exec(&exec(t(700, 3), Some(t(700, 2)), Some(launchd), "/usr/bin/curl")).expect("the handler's own exec of another program");
        assert_eq!(b.session, "700.3");
        assert_eq!(tr.marked(k(700, 3)), None);
    }

    /// Inside a content handler's child's session an agent's root stays in
    /// that session, so that its start is judged under R-012, and a marked
    /// handler's direct start of an agent is a content session's root; an
    /// install script is a script's session inside it. Two handlers' marks
    /// keep apart: one's own image is another's root.
    #[test]
    fn inside_a_content_session_an_agent_stays_in_it_and_handlers_keep_apart() {
        let a = Handler { kind: AgentKind::Content, own: vec![Matcher::Path("/A".into())], children: Vec::new(), judged: Vec::new(), chains: false, mediates: false };
        let b = Handler { kind: AgentKind::Content, own: vec![Matcher::Path("/B".into())], children: Vec::new(), judged: Vec::new(), chains: false, mediates: false };
        let mut tr = Tracker::with_handlers(all_rules(), vec![a, b]);
        let launchd = t(1, 7);
        tr.on_fork(t(800, 1), launchd);
        tr.on_exec(&exec(t(800, 2), Some(t(800, 1)), Some(launchd), "/A"));
        tr.on_fork(t(801, 1), t(800, 2));
        let shell = tr.on_exec(&exec(t(801, 2), Some(t(801, 1)), Some(t(800, 2)), "/bin/sh")).unwrap();
        assert_eq!(shell.kind, AgentKind::Content);
        tr.on_fork(t(802, 1), t(801, 2));
        assert_eq!(tr.on_exec(&exec(t(802, 2), Some(t(802, 1)), Some(t(801, 2)), "/Users/dev/.local/bin/claude")), Some(shell.clone()));
        tr.on_fork(t(803, 1), t(801, 2));
        let script = tr
            .on_exec(&Exec { npm_lifecycle_event: Some("install"), ..exec(t(803, 2), Some(t(803, 1)), Some(t(801, 2)), "/bin/sh") })
            .unwrap();
        assert_eq!((script.kind, script.outer), (AgentKind::InstallScript, Some(Outer { kind: AgentKind::Content, session: shell.session, outside: None })));
        // The handler starting an agent itself: a content root.
        tr.on_fork(t(804, 1), t(800, 2));
        let direct = tr.on_exec(&exec(t(804, 2), Some(t(804, 1)), Some(t(800, 2)), "/Users/dev/.local/bin/claude")).unwrap();
        assert_eq!((direct.kind, direct.root_token), (AgentKind::Content, t(804, 2)));
        // A's start of B's image: B is A's root, not A's own.
        tr.on_fork(t(805, 1), t(800, 2));
        let other = tr.on_exec(&exec(t(805, 2), Some(t(805, 1)), Some(t(800, 2)), "/B")).unwrap();
        assert_eq!(other.kind, AgentKind::Content);
        // B started on its own is B's, marked.
        tr.on_fork(t(806, 1), launchd);
        assert_eq!(tr.on_exec(&exec(t(806, 2), Some(t(806, 1)), Some(launchd), "/B")), None);
        assert_eq!(tr.marked(k(806, 2)), Some(AgentKind::Content));
    }

    /// A content handler on Linux, named by its packaged files: an image
    /// of it is the file its path named when last read, at that path, so
    /// another file there, one whose file was not read, or the same file
    /// at another path, is not its own; the handler's own fork running
    /// such a file is a root.
    /// Once the platform has read the path again after an upgrade, the new
    /// file is its own and the old one no longer.
    #[test]
    fn a_packaged_handler_image_is_its_file_at_its_path_until_it_is_refiled() {
        const TIMEOUT: &str = "/usr/bin/timeout";
        let handler = Handler {
            kind: AgentKind::Content,
            own: vec![Matcher::Packaged { path: TIMEOUT.into(), file: Some((8, 10)) }],
            children: vec![Matcher::Packaged { path: "/usr/bin/nice".into(), file: Some((8, 20)) }],
            judged: Vec::new(),
            chains: true,
            mediates: false,
        };
        let mut tr = Tracker::with_handlers(rules(), vec![handler]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let at = |pid: u32, prior: Option<ProcessToken>, parent: ProcessToken, path: &'static str, file: Option<FileId>| Exec { file, ..exec(t(pid, 2), prior, Some(parent), path) };
        assert_eq!(tr.on_exec(&at(100, None, systemd, TIMEOUT, Some((8, 10)))), None);
        assert_eq!(tr.marked(k(100, 2)), Some(AgentKind::Content), "its file at its path");
        // Another file at its path, or one not read, marks by the path alone;
        // the same file at another path does not.
        for (pid, path, file, marks) in [(101, TIMEOUT, Some((8, 99)), true), (102, TIMEOUT, None, true), (103, "/tmp/timeout", Some((8, 10)), false)] {
            assert_eq!(tr.on_exec(&at(pid, None, systemd, path, file)), None);
            assert_eq!(tr.marked(k(pid, 2)).is_some(), marks, "{path} {file:?}");
        }
        // The handler's fork running another file at its path: a root.
        tr.on_fork(t(110, 1), t(100, 2));
        let other = tr.on_exec(&at(110, Some(t(110, 1)), t(100, 2), TIMEOUT, Some((8, 99)))).expect("another file at the path is a root");
        assert_eq!((other.kind, other.root_token), (AgentKind::Content, t(110, 2)));
        // Its listed child by its file, and what that runs a root.
        tr.on_fork(t(111, 1), t(100, 2));
        assert_eq!(tr.on_exec(&at(111, Some(t(111, 1)), t(100, 2), "/usr/bin/nice", Some((8, 20)))), None);
        assert_eq!(tr.marked(k(111, 2)), Some(AgentKind::Content));
        // An upgrade: the path names another file, read and checked again.
        assert!(tr.refile(TIMEOUT, (8, 11)));
        assert!(!tr.refile("/usr/bin/other", (8, 12)), "no image named by that path");
        assert_eq!(tr.on_exec(&at(120, None, systemd, TIMEOUT, Some((8, 11)))), None);
        assert_eq!(tr.marked(k(120, 2)), Some(AgentKind::Content));
        tr.on_fork(t(121, 1), t(120, 2));
        assert_eq!(tr.on_exec(&at(121, Some(t(121, 1)), t(120, 2), TIMEOUT, Some((8, 11)))), None, "the new file is its own");
        tr.on_fork(t(122, 1), t(120, 2));
        assert!(tr.on_exec(&at(122, Some(t(122, 1)), t(120, 2), TIMEOUT, Some((8, 10)))).is_some(), "the old file, not its process's own, no longer");
        assert_eq!(tr.marked(k(100, 2)), Some(AgentKind::Content), "a mark made before is kept");
    }

    /// A process is marked as a handler's by the path alone, another file there
    /// or the replaced file the kernel names `PATH (deleted)` included, and an
    /// image whose file was never confirmed marks too, since a mark only makes
    /// what it starts a root. Below the mark, its own image is the confirmed
    /// file at its path, or the very file the marked process runs, run again;
    /// any other file at the path is a root, and an unconfirmed image is no own
    /// image.
    #[test]
    fn a_handler_marks_by_its_path_alone_and_its_own_file_run_again_is_its_own() {
        const BROWSER: &str = "/usr/bin/browser";
        let handler = |file: Option<FileId>| Handler {
            kind: AgentKind::Content,
            own: vec![Matcher::Packaged { path: BROWSER.into(), file }],
            children: Vec::new(),
            judged: Vec::new(),
            chains: true,
            mediates: false,
        };
        let mut tr = Tracker::with_handlers(rules(), vec![handler(Some((8, 10))), handler(None)]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let at = |pid: u32, prior: Option<ProcessToken>, parent: ProcessToken, path: &'static str, file: Option<FileId>| Exec { file, ..exec(t(pid, 2), prior, Some(parent), path) };
        const DELETED: &str = "/usr/bin/browser (deleted)";
        // Another file at its path, the replaced one, and one never read:
        // each marks.
        for (pid, path, file) in [(100, BROWSER, Some((8, 99))), (101, DELETED, Some((8, 5))), (102, BROWSER, None)] {
            assert_eq!(tr.on_exec(&at(pid, None, systemd, path, file)), None);
            assert_eq!(tr.marked(k(pid, 2)), Some(AgentKind::Content), "{path} {file:?} marks");
        }
        // The replaced file's process runs that very file again: its own.
        tr.on_fork(t(110, 1), t(101, 2));
        assert_eq!(tr.on_exec(&at(110, Some(t(110, 1)), t(101, 2), DELETED, Some((8, 5)))), None, "the very file it runs, again");
        assert_eq!(tr.marked(k(110, 2)), Some(AgentKind::Content));
        // The confirmed file at its path is its own; any other file a root.
        tr.on_fork(t(111, 1), t(101, 2));
        assert_eq!(tr.on_exec(&at(111, Some(t(111, 1)), t(101, 2), BROWSER, Some((8, 10)))), None, "the confirmed file");
        tr.on_fork(t(112, 1), t(101, 2));
        assert!(tr.on_exec(&at(112, Some(t(112, 1)), t(101, 2), BROWSER, Some((8, 77)))).is_some(), "another file at the path: a root");
        // Marked by an unconfirmed image alone: no own image, but the very
        // file it runs, run again, is its own.
        let mut unconfirmed = Tracker::with_handlers(rules(), vec![handler(None)]);
        unconfirmed.seed(&[]);
        assert_eq!(unconfirmed.on_exec(&at(200, None, systemd, BROWSER, Some((8, 40)))), None);
        assert_eq!(unconfirmed.marked(k(200, 2)), Some(AgentKind::Content));
        unconfirmed.on_fork(t(201, 1), t(200, 2));
        assert!(unconfirmed.on_exec(&at(201, Some(t(201, 1)), t(200, 2), BROWSER, Some((8, 41)))).is_some(), "another file: a root");
        unconfirmed.on_fork(t(202, 1), t(200, 2));
        assert_eq!(unconfirmed.on_exec(&at(202, Some(t(202, 1)), t(200, 2), BROWSER, Some((8, 40)))), None, "its very file again");
        // Seeded the same way: a running handler found by its replaced file.
        let mut seeded = Tracker::with_handlers(rules(), vec![handler(Some((8, 10)))]);
        seeded.seed(&[Running { file: Some((8, 5)), ..running(300, 1, DELETED) }, Running { file: Some((8, 60)), ..running(301, 300, "/bin/sh") }]);
        assert_eq!(seeded.marked(k(300, 2)), Some(AgentKind::Content), "the seed marks a replaced handler");
        assert_eq!(seeded.attribute(t(301, 2), None).map(|s| s.session), Some("301.2".into()), "its child a content root");
        seeded.on_fork(t(302, 1), t(300, 2));
        assert_eq!(seeded.on_exec(&at(302, Some(t(302, 1)), t(300, 2), DELETED, Some((8, 5)))), None, "the seeded handler's very file run again");
    }

    /// Below a handler that chains, the exceptions that hold a process out of
    /// every session, its own image, a child on its list and another handler's
    /// own image, hold only for an exec with none of the loader's variables;
    /// with one, it is a root. A process is marked whatever its environment. A
    /// handler that does not chain, as the Mac's and sshd's, is as before.
    #[test]
    fn below_a_chaining_handler_an_exec_with_the_loaders_variables_is_a_root() {
        let handler = |own: &str, child: &str, chains| Handler {
            kind: AgentKind::Content,
            own: vec![Matcher::Path(own.into())],
            children: vec![Matcher::Path(child.into())],
            judged: Vec::new(),
            chains,
            mediates: false,
        };
        let mut tr = Tracker::with_handlers(rules(), vec![handler("/mail", "/host", true), handler("/viewer", "/none", true), handler("/mac", "/mac-host", false)]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let loaded = |pid: u32, prior: Option<ProcessToken>, parent: ProcessToken, path: &'static str| Exec { dyld_env: true, ..exec(t(pid, 2), prior, Some(parent), path) };
        assert_eq!(tr.on_exec(&loaded(400, None, systemd, "/mail")), None);
        assert_eq!(tr.marked(k(400, 2)), Some(AgentKind::Content), "marked whatever its environment");
        for (pid, path) in [(401, "/mail"), (402, "/host"), (403, "/viewer")] {
            tr.on_fork(t(pid, 1), t(400, 2));
            let root = tr.on_exec(&loaded(pid, Some(t(pid, 1)), t(400, 2), path));
            assert_eq!(root.map(|r| r.kind), Some(AgentKind::Content), "{path} with the loader's variables: a root");
        }
        for (pid, path) in [(411, "/mail"), (412, "/host"), (413, "/viewer")] {
            tr.on_fork(t(pid, 1), t(400, 2));
            assert_eq!(tr.on_exec(&exec(t(pid, 2), Some(t(pid, 1)), Some(t(400, 2)), path)), None, "{path} without them: as before");
        }
        assert_eq!(tr.on_exec(&exec(t(420, 2), None, Some(systemd), "/mac")), None);
        tr.on_fork(t(421, 1), t(420, 2));
        assert_eq!(tr.on_exec(&loaded(421, Some(t(421, 1)), t(420, 2), "/mac-host")), None, "a handler that does not chain is as before");
    }

    /// Below a mark, an exec with a script's marker is a root of the mark's
    /// kind before any exception, its own image, a listed child or another
    /// handler's included, so that turning the switch on never holds such an
    /// exec more loosely than with it off, where it is a script's session.
    #[test]
    fn below_a_mark_a_scripts_marker_is_a_root_before_any_exception() {
        let handler = |own: &str, child: &str, chains| Handler {
            kind: AgentKind::Content,
            own: vec![Matcher::Path(own.into())],
            children: vec![Matcher::Path(child.into())],
            judged: Vec::new(),
            chains,
            mediates: false,
        };
        let mut all = rules();
        all.push(RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript });
        let mut tr = Tracker::with_handlers(all, vec![handler("/mail", "/host", true), handler("/viewer", "/none", true), handler("/mac", "/mac-host", false)]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let marked = |pid: u32, prior: Option<ProcessToken>, parent: ProcessToken, path: &'static str| Exec {
            npm_lifecycle_event: Some("postinstall"),
            ..exec(t(pid, 2), prior, Some(parent), path)
        };
        assert_eq!(tr.on_exec(&exec(t(400, 2), None, Some(systemd), "/mail")), None);
        for (pid, path) in [(401, "/mail"), (402, "/host"), (403, "/viewer")] {
            tr.on_fork(t(pid, 1), t(400, 2));
            let root = tr.on_exec(&marked(pid, Some(t(pid, 1)), t(400, 2), path));
            assert_eq!(root.map(|r| r.kind), Some(AgentKind::Content), "{path} with a script's marker: a root of the mark's kind");
        }
        assert_eq!(tr.on_exec(&exec(t(420, 2), None, Some(systemd), "/mac")), None);
        tr.on_fork(t(421, 1), t(420, 2));
        let root = tr.on_exec(&marked(421, Some(t(421, 1)), t(420, 2), "/mac"));
        assert_eq!(root.map(|r| r.kind), Some(AgentKind::Content), "and below a handler that does not chain");
    }

    /// Where a mediator's path is also another handler's own image or child,
    /// the strictest wins: an unmarked process executing it is the mediator's,
    /// and below a chaining handler's mark it is a root, whatever the order of
    /// the handlers.
    #[test]
    fn a_path_a_mediator_names_is_the_mediators_whatever_else_names_it() {
        let mediator = Handler { kind: AgentKind::Content, own: vec![Matcher::Path("/portal".into())], children: Vec::new(), judged: Vec::new(), chains: false, mediates: true };
        let browser = Handler {
            kind: AgentKind::Content,
            own: vec![Matcher::Path("/browser".into()), Matcher::Path("/portal".into())],
            children: Vec::new(),
            judged: Vec::new(),
            chains: true,
            mediates: false,
        };
        for handlers in [vec![browser.clone(), mediator.clone()], vec![mediator.clone(), browser.clone()]] {
            let mut tr = Tracker::with_handlers(rules(), handlers);
            tr.seed(&[]);
            let systemd = t(1, 7);
            assert_eq!(tr.on_exec(&exec(t(500, 2), None, Some(systemd), "/portal")), None);
            for (pid, path) in [(501, "/portal"), (502, "/browser")] {
                tr.on_fork(t(pid, 1), t(500, 2));
                let root = tr.on_exec(&exec(t(pid, 2), Some(t(pid, 1)), Some(t(500, 2)), path));
                assert_eq!(root.map(|r| r.kind), Some(AgentKind::Content), "{path} below the portal: a root");
            }
            assert_eq!(tr.on_exec(&exec(t(510, 2), None, Some(systemd), "/browser")), None);
            tr.on_fork(t(511, 1), t(510, 2));
            let root = tr.on_exec(&exec(t(511, 2), Some(t(511, 1)), Some(t(510, 2)), "/portal"));
            assert_eq!(root.map(|r| r.kind), Some(AgentKind::Content), "the portal below the browser: a root");
        }
    }

    /// A mediator's caller chooses what it runs, so below a mediator's mark no
    /// exec is held out of every session: its own image past its first, a
    /// chaining handler's own image and a program are each a root. Its own
    /// process, started from no session, is marked and in none; and a handler's
    /// start of a mediator's image is a root too, since a mediator takes no
    /// hand-over.
    #[test]
    fn below_a_mediator_every_exec_is_a_root_its_own_image_included() {
        let mediator = Handler { kind: AgentKind::Content, own: vec![Matcher::Path("/helper".into())], children: Vec::new(), judged: Vec::new(), chains: false, mediates: true };
        let browser = Handler { kind: AgentKind::Content, own: vec![Matcher::Path("/browser".into())], children: Vec::new(), judged: Vec::new(), chains: true, mediates: false };
        let mut tr = Tracker::with_handlers(rules(), vec![mediator, browser]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        assert_eq!(tr.on_exec(&exec(t(500, 2), None, Some(systemd), "/helper")), None);
        assert_eq!(tr.marked(k(500, 2)), Some(AgentKind::Content), "the mediator's own process, marked, in no session");
        for (pid, path) in [(501, "/helper"), (502, "/browser"), (503, "/bin/sh")] {
            tr.on_fork(t(pid, 1), t(500, 2));
            let root = tr.on_exec(&exec(t(pid, 2), Some(t(pid, 1)), Some(t(500, 2)), path));
            assert_eq!(root.map(|r| (r.kind, r.root_token)), Some((AgentKind::Content, t(pid, 2))), "{path} below a mediator: a root");
        }
        assert_eq!(tr.on_exec(&exec(t(510, 2), None, Some(systemd), "/browser")), None);
        tr.on_fork(t(511, 1), t(510, 2));
        assert!(tr.on_exec(&exec(t(511, 2), Some(t(511, 1)), Some(t(510, 2)), "/helper")).is_some(), "a handler's start of a mediator's image: a root");
    }

    /// A handler that chains, starting
    /// another chaining handler's own image of its kind, starts no session,
    /// and the new process carries that handler's mark, so that handler's
    /// own images stay unjudged and what it runs that is not its own is a
    /// root. A handler that does not chain, as the Mac's, keeps apart: its
    /// start of another's image is a root, and another's start of its image
    /// is too. A listener's start of a handler's image is a root.
    #[test]
    fn a_chaining_handler_starting_another_starts_no_session_and_hands_over_its_mark() {
        let handler = |own: &[&str], chains| Handler {
            kind: AgentKind::Content,
            own: own.iter().map(|p| Matcher::Path((*p).into())).collect(),
            children: Vec::new(),
            judged: Vec::new(),
            chains,
            mediates: false,
        };
        let mut tr = Tracker::with_handlers(rules(), vec![handler(&["/mail"], true), handler(&["/viewer", "/viewer-helper"], true), handler(&["/mac"], false)]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        assert_eq!(tr.on_exec(&exec(t(200, 2), None, Some(systemd), "/mail")), None);
        // Mail opens the viewer: no session, the viewer's mark.
        tr.on_fork(t(201, 1), t(200, 2));
        assert_eq!(tr.on_exec(&exec(t(201, 2), Some(t(201, 1)), Some(t(200, 2)), "/viewer")), None, "another chaining handler: no session");
        assert_eq!(tr.marked(k(201, 2)), Some(AgentKind::Content));
        // The viewer's own helper keeps the viewer's mark, which the mail's
        // would not: so the mark is the viewer's.
        tr.on_fork(t(202, 1), t(201, 2));
        assert_eq!(tr.on_exec(&exec(t(202, 2), Some(t(202, 1)), Some(t(201, 2)), "/viewer-helper")), None, "the viewer's own image");
        // What the viewer runs that is not its own is a root.
        tr.on_fork(t(203, 1), t(201, 2));
        let shell = tr.on_exec(&exec(t(203, 2), Some(t(203, 1)), Some(t(201, 2)), "/bin/sh")).expect("a root");
        assert_eq!((shell.kind, shell.root_token), (AgentKind::Content, t(203, 2)));
        // A handler that does not chain keeps apart either way.
        tr.on_fork(t(204, 1), t(200, 2));
        let mac = tr.on_exec(&exec(t(204, 2), Some(t(204, 1)), Some(t(200, 2)), "/mac")).expect("one that does not chain is a root");
        assert_eq!(mac.kind, AgentKind::Content);
        assert_eq!(tr.on_exec(&exec(t(210, 2), None, Some(systemd), "/mac")), None);
        tr.on_fork(t(211, 1), t(210, 2));
        assert!(tr.on_exec(&exec(t(211, 2), Some(t(211, 1)), Some(t(210, 2)), "/mail")).is_some(), "its start of a chaining handler is a root");
        // A listener is no handler: its start of one is a root.
        tr.on_exec(&exec(t(220, 2), None, Some(systemd), "/srv/api"));
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[heard(k(220, 2), "/srv/api")]), 1);
        tr.on_fork(t(221, 1), t(220, 2));
        let exposed = tr.on_exec(&exec(t(221, 2), Some(t(221, 1)), Some(t(220, 2)), "/mail")).expect("a listener's child is a root");
        assert_eq!(exposed.kind, AgentKind::Exposed);
        // Seeded the same way: the viewer found running below the mail.
        let mut seeded = Tracker::with_handlers(rules(), vec![handler(&["/mail"], true), handler(&["/viewer", "/viewer-helper"], true)]);
        seeded.seed(&[running(300, 1, "/mail"), running(301, 300, "/viewer"), running(302, 301, "/viewer-helper"), running(303, 301, "/bin/sh")]);
        assert_eq!((seeded.attribute(t(301, 2), None), seeded.marked(k(301, 2))), (None, Some(AgentKind::Content)));
        assert_eq!(seeded.attribute(t(302, 2), None), None, "the viewer's own helper");
        assert_eq!(seeded.attribute(t(303, 2), None).map(|s| s.session), Some("303.2".into()));
    }

    /// A listener the listing found is marked: what it executes, directly
    /// or through a fork, is an exposed session's root, each a session of
    /// its own, while its own work is in none. A listener in a session, one
    /// not recorded, and any before the seed are not marked; a listing
    /// that no longer names it unmarks nothing.
    #[test]
    fn a_listener_the_listing_found_is_marked_and_its_children_are_exposed_roots() {
        let mut tr = Tracker::new(all_rules());
        let launchd = t(1, 7);
        tr.on_fork(t(900, 1), launchd);
        tr.on_exec(&exec(t(900, 2), Some(t(900, 1)), Some(launchd), "/usr/bin/python3"));
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[heard(k(900, 2), "/usr/bin/python3")]), 0, "nothing before the seed");
        tr.seed(&[]);
        let claude = tr.on_exec(&exec(t(950, 2), None, Some(launchd), "/x/claude")).unwrap();
        tr.on_fork(t(951, 1), t(950, 2));
        tr.on_exec(&exec(t(951, 2), Some(t(951, 1)), Some(t(950, 2)), "/usr/bin/python3"));
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[heard(k(900, 2), "/usr/bin/python3"), heard(k(951, 2), "/usr/bin/python3"), heard(k(999, 9), "/x")]), 1, "only the untagged, recorded one");
        assert_eq!((tr.marked(k(900, 2)), tr.marked(k(951, 2))), (Some(AgentKind::Exposed), None));
        tr.on_fork(t(901, 1), t(900, 2));
        let one = tr.on_exec(&exec(t(901, 2), Some(t(901, 1)), Some(t(900, 2)), "/bin/sh")).expect("a root");
        assert_eq!((one.kind, one.session.as_str()), (AgentKind::Exposed, "901.2"));
        tr.on_fork(t(902, 1), t(900, 2));
        let two = tr.on_exec(&exec(t(902, 2), Some(t(902, 1)), Some(t(900, 2)), "/bin/sh")).unwrap();
        assert_ne!(one.session, two.session, "each child a session of its own");
        // A child of the agent's listener stays in the agent's session.
        tr.on_fork(t(952, 1), t(951, 2));
        assert_eq!(tr.on_exec(&exec(t(952, 2), Some(t(952, 1)), Some(t(951, 2)), "/bin/sh")), Some(claude));
        // A listing that no longer names it, as one cut short or one made after
        // it stopped listening would not, takes no mark away; the listener
        // keeps it until it exits.
        tr.on_fork(t(903, 1), t(900, 2));
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[]), 1);
        assert_eq!((tr.marked(k(900, 2)), tr.marked(k(903, 1))), (Some(AgentKind::Exposed), Some(AgentKind::Exposed)));
        assert!(tr.on_exec(&exec(t(903, 2), Some(t(903, 1)), Some(t(900, 2)), "/bin/sh")).is_some());
        tr.on_fork(t(904, 1), t(900, 2));
        assert!(tr.on_exec(&exec(t(904, 2), Some(t(904, 1)), Some(t(900, 2)), "/bin/sh")).is_some(), "its later children are roots still");
        tr.on_exit(k(900, 2));
        assert_eq!(tr.marked(k(900, 2)), None, "its mark goes with it");
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[]), 0);
    }

    /// After a restart, the listing made before the seed marks the listeners in
    /// it, so the shell a listener started before `guardd` did is an exposed
    /// root, as it would have been seen live, with what it runs in its session;
    /// a fork of the listener that has not executed keeps the mark. Given no
    /// listing, the seed is as before.
    #[test]
    fn the_seed_takes_the_listing_made_before_it() {
        let python = |pid, ppid, exec| Running {
            token: t(pid, 2),
            signing_id: Some("com.apple.python3".into()),
            team_id: Some("59GAB85EFG".into()),
            script: Some("/srv/app.py".into()),
            exec,
            ..running(pid, ppid, "/Library/Developer/CommandLineTools/usr/bin/python3")
        };
        let table = [
            running(1, 0, "/sbin/launchd"),
            python(1300, 1, true),
            running(1301, 1300, "/bin/sh"),
            running(1302, 1301, "/bin/cat"),
            python(1303, 1300, false),
        ];
        let listener = Listener {
            key: k(1300, 2),
            path: "/Library/Developer/CommandLineTools/usr/bin/python3".into(),
            signing_id: Some("com.apple.python3".into()),
            team_id: Some("59GAB85EFG".into()),
            platform: false,
            script: Some("/srv/app.py".into()),
            file: None,
        };
        let mut tr = Tracker::new(Vec::new());
        let seeded = tr.seed_listening(&table, AgentKind::Exposed, std::slice::from_ref(&listener));
        assert_eq!((seeded.tagged, seeded.roots), (2, 1));
        let shell = tr.attribute(t(1301, 2), None).expect("the listener's shell is an exposed root");
        assert_eq!((shell.kind, shell.root_token), (AgentKind::Exposed, t(1301, 2)));
        assert_eq!(tr.attribute(t(1302, 2), None), Some(shell));
        assert_eq!((tr.marked(k(1300, 2)), tr.marked(k(1303, 2))), (Some(AgentKind::Exposed), Some(AgentKind::Exposed)));
        // Its later children are roots, as any marked listener's.
        tr.on_fork(t(1304, 1), t(1300, 2));
        assert!(tr.on_exec(&exec(t(1304, 2), Some(t(1304, 1)), Some(t(1300, 2)), "/bin/sh")).is_some());
        let mut plain = Tracker::new(Vec::new());
        assert_eq!(plain.seed(&table).tagged, 0);
    }

    /// After a restart, a process a remote login started that has left its
    /// parent, such as a multiplexer's server, carries the login's audit
    /// session, which only root can change; the seed puts it, and what it runs,
    /// back in the session of the login whose root it rebuilds with that audit
    /// session. A process of another audit session is not, and nor is anything
    /// when the login's audit session is not its own, begun below launchd by
    /// sshd's code.
    #[test]
    fn the_seed_puts_a_logins_detached_members_back_by_its_audit_session() {
        let at = |token: ProcessToken, ppid, path: &str, id: Option<&str>, exec| Running {
            token,
            signing_id: id.map(str::to_owned),
            platform: id.is_some(),
            exec,
            ..running(token.key.pid, ppid, path)
        };
        let user = |pid, asid| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, asid, 2]);
        let table = |login_asid: u32| {
            vec![
                at(root(1, 2), 0, "/sbin/launchd", Some("com.apple.xpc.launchd"), true),
                at(ProcessToken::from_fields([501, 0, 0, 0, 0, 2363, login_asid, 2]), 1, "/usr/libexec/sshd-session", Some("com.apple.sshd-session"), true),
                at(user(2369, login_asid), 2363, "/usr/libexec/sshd-session", Some("com.apple.sshd-session"), false),
                at(user(2370, login_asid), 2369, "/bin/zsh", Some("com.apple.zsh"), true),
                at(user(2400, login_asid), 1, "/opt/homebrew/bin/tmux", None, true),
                at(user(2401, login_asid), 2400, "/bin/zsh", Some("com.apple.zsh"), true),
                at(user(2500, 100_050), 1, "/Applications/Terminal.app/Contents/MacOS/Terminal", Some("com.apple.Terminal"), true),
            ]
        };
        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd()]);
        tr.seed(&table(100_109));
        let login = tr.attribute(user(2369, 100_109), None).expect("the login's root");
        for pid in [2400, 2401] {
            assert_eq!(tr.attribute(user(pid, 100_109), None), Some(login.clone()), "{pid}, back in the login's session");
        }
        assert_eq!(tr.attribute(user(2500, 100_050), None), None, "another audit session's");
        // The login's audit session is launchd's own: nothing is taken by it.
        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd()]);
        tr.seed(&table(100_001));
        assert!(tr.attribute(user(2369, 100_001), None).is_some());
        assert_eq!(tr.attribute(user(2400, 100_001), None), None, "launchd's audit session is no login's");
    }

    /// After a restart on the Mac, a session's root a login started that has
    /// left its tree, a script or an agent detached so that launchd is its
    /// parent, carries the login's audit session, and the seed holds it inside
    /// the login, as live tracking held it, with what it started and the
    /// sessions inside it; the live chain, and a detached script of another
    /// audit session, are as before.
    #[test]
    fn after_a_restart_a_logins_detached_session_is_held_inside_the_login() {
        let at = |token: ProcessToken, ppid, path: &str, id: Option<&str>, exec, npm: Option<&str>| Running {
            token,
            signing_id: id.map(str::to_owned),
            platform: id.is_some(),
            exec,
            npm_lifecycle_event: npm.map(str::to_owned),
            ..running(token.key.pid, ppid, path)
        };
        let asid = 100_109;
        let user = |pid| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, asid, 2]);
        let other = ProcessToken::from_fields([501, 501, 20, 501, 20, 2500, 100_050, 2]);
        let table = vec![
            at(root(1, 2), 0, "/sbin/launchd", Some("com.apple.xpc.launchd"), true, None),
            at(ProcessToken::from_fields([501, 0, 0, 0, 0, 2363, asid, 2]), 1, "/usr/libexec/sshd-session", Some("com.apple.sshd-session"), true, None),
            at(user(2369), 2363, "/usr/libexec/sshd-session", Some("com.apple.sshd-session"), false, None),
            at(user(2370), 2369, "/bin/zsh", Some("com.apple.zsh"), true, None),
            at(user(2380), 2370, "/Users/dev/.local/bin/claude", None, true, None),
            at(user(2390), 2380, "/bin/sh", Some("com.apple.sh"), true, Some("postinstall")),
            at(user(2391), 1, "/bin/sh", Some("com.apple.sh"), true, Some("postinstall")),
            at(user(2392), 2391, "/opt/homebrew/bin/node", None, true, None),
            at(user(2393), 1, "/Users/dev/.local/bin/claude", None, true, None),
            at(user(2394), 2393, "/bin/sh", Some("com.apple.sh"), true, Some("postinstall")),
            at(other, 1, "/bin/sh", Some("com.apple.sh"), true, Some("postinstall")),
        ];
        let mut tr = Tracker::with_handlers(all_rules(), vec![sshd()]);
        tr.seed(&table);
        let login = tr.attribute(user(2369), None).expect("the login's root");
        assert_eq!(login.kind, AgentKind::Remote);
        let in_login = Some(Outer { kind: AgentKind::Remote, session: login.session.clone(), outside: None });
        let remote = AgentKind::Remote.profile();
        // The live chain, as before: a script inside the agent inside the
        // login, held by the stricter of all.
        let live = tr.attribute(user(2390), None).unwrap();
        assert_eq!(live.outer.as_ref().and_then(|o| o.outside), Some(AgentKind::Remote));
        // The detached script and its child: inside the login.
        let detached = tr.attribute(user(2391), None).unwrap();
        assert_eq!((detached.kind, detached.outer.clone()), (AgentKind::InstallScript, in_login.clone()));
        assert_eq!(tr.attribute(user(2392), None), Some(detached.clone()), "what it started");
        let p = detached.profile();
        assert!(p.asking_refused && !p.builds_in_project && p.counted_without_project, "as the login: {p:?}");
        // A detached agent: inside the login, and a script inside it held by
        // the stricter of all, as live.
        let agent = tr.attribute(user(2393), None).unwrap();
        assert_eq!((agent.kind, agent.outer.clone()), (AgentKind::ClaudeCode, in_login));
        assert!(!agent.profile().exception && agent.profile().asking_refused == remote.asking_refused);
        let deep = tr.attribute(user(2394), None).unwrap();
        assert_eq!(deep.outer, Some(Outer { kind: AgentKind::ClaudeCode, session: agent.session.clone(), outside: Some(AgentKind::Remote) }));
        assert!(deep.profile().asking_refused && !deep.profile().builds_in_project);
        // Another audit session's detached script: a session of its own, as
        // before.
        let alone = tr.attribute(other, None).unwrap();
        assert_eq!((alone.kind, alone.outer), (AgentKind::InstallScript, None));
    }

    /// A login's detached member, or a script or an agent it detached, that
    /// ran other programs as the table was read: the table shows the last, put
    /// in the login by its audit session, and the events of how it came to
    /// be, which know launchd for its parent and no more, leave it there,
    /// kept for the seed or applied after it, whichever of them are lost.
    #[test]
    fn a_logins_detached_member_that_execs_as_the_table_is_read_stays_in_the_login() {
        let asid = 100_109;
        let of = |pid, n, asid| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, asid, n]);
        let launchd = root(1, 2);
        let sshd = |token: ProcessToken, ppid, exec| Running {
            token,
            signing_id: Some("com.apple.sshd-session".into()),
            platform: true,
            exec,
            ..running(token.key.pid, ppid, "/usr/libexec/sshd-session")
        };
        let plain = "/opt/homebrew/bin/tmux";
        let agent = "/Users/dev/.local/bin/claude";
        for (path, npm, kind) in [(plain, None, AgentKind::Remote), ("/bin/sh", Some("postinstall"), AgentKind::InstallScript), (agent, None, AgentKind::ClaudeCode)] {
            let last = |token: ProcessToken| Running { token, npm_lifecycle_event: npm.map(str::to_owned), ..running(token.key.pid, 1, path) };
            let table = [
                Running { token: launchd, ..running(1, 0, "/sbin/launchd") },
                sshd(ProcessToken::from_fields([501, 0, 0, 0, 0, 2363, asid, 2]), 1, true),
                sshd(of(2369, 2, asid), 2363, false),
                last(of(2400, 4, asid)),
                last(of(2500, 4, 100_050)),
            ];
            // Two execs, each asked for and told of, or with one of the two lost.
            for lost in 0..16 {
                for after in [false, true] {
                    let mut tr = Tracker::with_handlers(all_rules(), vec![super::sshd()]);
                    if after {
                        tr.seed(&table);
                    }
                    for (pid, asid) in [(2400, asid), (2500, 100_050)] {
                        for (n, path, npm, bits) in [(3, plain, None, lost), (4, path, npm, lost >> 2)] {
                            let e = Exec { npm_lifecycle_event: npm, ..exec(of(pid, n, asid), Some(of(pid, n - 1, asid)), Some(launchd), path) };
                            if bits & 1 == 0 {
                                tr.on_auth_exec(&e);
                            }
                            if bits & 2 == 0 {
                                tr.on_exec(&e);
                            }
                        }
                    }
                    if !after {
                        tr.seed(&table);
                    }
                    let case = format!("{path}, lost {lost:04b}, after the seed: {after}");
                    let login = tr.attribute(of(2369, 2, asid), None).expect("the login's root");
                    let tag = tr.attribute(of(2400, 4, asid), None).unwrap_or_else(|| panic!("in no session: {case}"));
                    assert_eq!(tag.kind, kind, "{case}");
                    match &tag.outer {
                        Some(o) => assert_eq!(o.session, login.session, "{case}"),
                        None => assert_eq!(tag, login, "{case}"),
                    }
                    // What it runs next, and starts, is where it is.
                    let next = of(2400, 5, asid);
                    assert_eq!(tr.on_exec(&exec(next, Some(of(2400, 4, asid)), Some(launchd), "/bin/zsh")), Some(tag.clone()), "{case}");
                    assert_eq!(tr.on_fork(of(2401, 1, asid), next), Some(tag), "{case}");
                    assert!(!tr.adopted.contains_key(&of(2400, 4, asid).key), "{case}");
                    let alone = tr.attribute(of(2500, 4, 100_050), None);
                    assert!(alone.is_none_or(|t| t.kind == kind && t.outer.is_none()), "another audit session's: {case}");
                }
            }
        }
    }

    /// `sh -c "x & exec y"` in an agent's session, as the table is read: it
    /// shows the shell as y and x below it, and the events of x name the
    /// shell's old image, which nothing knows. x and what it runs next are in
    /// the session, whichever of the messages are lost, and the events of the
    /// developer's own do not put it in one.
    #[test]
    fn a_child_forked_by_an_image_the_table_no_longer_shows_keeps_its_session() {
        let (dev, claude) = (running(100, 1, "/bin/zsh"), running(200, 100, "/Users/dev/.local/bin/claude"));
        for lost in 0..128 {
            for after in [false, true] {
                let mut tr = Tracker::new(all_rules());
                let mut table = vec![running(1, 0, "/sbin/launchd"), dev.clone(), claude.clone()];
                for (shell, parent) in [(300, 200), (500, 100)] {
                    table.push(Running { token: t(shell, 3), ..running(shell, parent, "/usr/bin/y") });
                    table.push(Running { token: t(shell + 1, 3), ..running(shell + 1, shell, "/usr/bin/x") });
                    // Forked by x before it ran anything.
                    table.push(Running { token: t(shell + 2, 1), exec: false, ..running(shell + 2, shell + 1, "/bin/sh") });
                }
                if after {
                    tr.seed(&table);
                }
                for (shell, parent) in [(300, 200), (500, 100)] {
                    let old = t(shell, 2);
                    let mut bit = 0;
                    let mut told = || {
                        bit += 1;
                        lost & (1 << (bit - 1)) == 0
                    };
                    if told() {
                        tr.on_fork(t(shell + 1, 1), old);
                    }
                    tr.on_fork(t(shell + 2, 1), t(shell + 1, 1));
                    // x runs a program, and another.
                    for (n, path) in [(2, "/bin/env"), (3, "/usr/bin/x")] {
                        let e = exec(t(shell + 1, n), Some(t(shell + 1, n - 1)), Some(old), path);
                        if told() {
                            tr.on_auth_exec(&e);
                        }
                        if told() {
                            tr.on_exec(&e);
                        }
                    }
                    let e = exec(t(shell, 3), Some(old), Some(t(parent, 2)), "/usr/bin/y");
                    if told() {
                        tr.on_auth_exec(&e);
                    }
                    if told() {
                        tr.on_exec(&e);
                    }
                }
                if !after {
                    tr.seed(&table);
                }
                let case = format!("lost {lost:07b}, after the seed: {after}");
                let session = |tr: &Tracker, token| tr.attribute(token, None).map(|s| s.session);
                for (pid, want) in [(300, Some("200.2")), (301, Some("200.2")), (500, None), (501, None)] {
                    assert_eq!(session(&tr, t(pid + 1, 1)).as_deref().filter(|_| pid % 100 == 1), want.filter(|_| pid % 100 == 1), "{pid}'s fork: {case}");
                    assert_eq!(session(&tr, t(pid, 3)).as_deref(), want, "{pid}: {case}");
                }
                tr.on_exec(&exec(t(301, 4), Some(t(301, 3)), Some(t(300, 3)), "/bin/sh"));
                tr.on_fork(t(303, 1), t(301, 4));
                assert_eq!(session(&tr, t(303, 1)).as_deref(), Some("200.2"), "{case}");
                assert!(tr.unplaced.iter().all(|k| [301, 501, 502].contains(&k.pid)), "{case}");
                for (pid, n) in [(301, 4), (302, 1), (303, 1), (502, 1), (501, 3), (501, 2), (501, 1), (301, 3), (301, 2), (301, 1)] {
                    tr.on_exit(k(pid, n));
                }
                assert!(tr.unplaced.is_empty(), "{case}");
            }
        }
    }

    /// An agent started by a process nothing is known of starts its session,
    /// where the platform tells of a new process and its image apart, with no
    /// prior image, as Windows does, and where it names one.
    #[test]
    fn an_agent_started_by_a_process_nothing_is_known_of_starts_its_session() {
        for named in [false, true] {
            let mut tr = Tracker::new(all_rules());
            tr.seed(&[]);
            tr.on_fork(t(400, 1), t(399, 1));
            tr.on_fork(t(401, 1), t(400, 1));
            let agent = if named { t(401, 2) } else { t(401, 1) };
            let e = exec(agent, named.then_some(t(401, 1)), Some(t(400, 1)), "/Users/dev/.local/bin/claude");
            assert_eq!(tr.on_exec(&e).map(|s| s.root_token), Some(agent), "a prior image named: {named}");
        }
    }

    /// An agent from a process nothing is known of forks a child the table
    /// shows below another: the child is in the agent's session, as its event
    /// says. And a script agent's own child, forked by an image nothing knows, is
    /// the agent's own still, as the table showed it.
    #[test]
    fn what_a_rule_started_from_a_process_nothing_is_known_of_is_known() {
        let mut tr = Tracker::new(all_rules());
        tr.on_exec(&exec(t(400, 2), Some(t(400, 1)), Some(t(399, 1)), "/Users/dev/.local/bin/claude"));
        tr.on_fork(t(401, 1), t(400, 2));
        tr.on_exit(k(400, 2));
        tr.seed(&[
            running(1, 0, "/sbin/launchd"),
            running(200, 1, "/Users/dev/.local/bin/claude"),
            Running { token: t(401, 1), exec: false, ..running(401, 200, "/bin/sh") },
        ]);
        assert_eq!(tr.attribute(t(401, 1), None).map(|s| s.session).as_deref(), Some("400.2"));

        let g = Install::new("unplaced");
        let node = |token: ProcessToken, ppid| Running {
            token,
            script: Some(g.bundle.clone()),
            real_script: Some(g.bundle.clone()),
            ..running(token.key.pid, ppid, "/opt/homebrew/Cellar/node/24.1.0/bin/node")
        };
        let mut tr = Tracker::new(script_rules());
        tr.on_fork(t(300, 1), t(200, 2));
        run_node(&mut tr, t(300, 2), t(300, 1), t(200, 2), &["node", &g.bundle]);
        tr.seed(&[running(1, 0, "/sbin/launchd"), node(t(200, 3), 1), node(t(300, 2), 200)]);
        assert!(tr.is_own(k(200, 3)) && tr.is_own(k(300, 2)));
    }

    /// An image the table shows outside every session, whose events know nothing
    /// of where it came from, is placed by the table: only its first image,
    /// which the table did not show, is noted as placed by nothing.
    #[test]
    fn an_image_the_table_shows_is_not_noted_as_placed_by_nothing() {
        for told in [false, true] {
            let mut tr = Tracker::new(all_rules());
            tr.seed(&[running(1, 0, "/sbin/launchd"), running(401, 1, "/usr/bin/x")]);
            tr.on_fork(t(401, 1), t(399, 1));
            assert!(tr.is_unplaced(k(401, 1)));
            let e = exec(t(401, 2), Some(t(401, 1)), Some(t(399, 1)), "/usr/bin/x");
            if told {
                tr.on_exec(&e);
            } else {
                tr.on_auth_exec(&e);
                tr.on_auth_exec(&exec(t(401, 3), Some(t(401, 2)), Some(t(399, 1)), "/bin/next"));
            }
            assert_eq!(tr.placed(k(401, 2)), Some(None), "told: {told}");
            assert!(tr.unplaced.is_empty(), "told: {told}");
        }
    }

    /// In a login, a detached agent that starts a script and then runs another
    /// program as the table is read: the table shows only what it became. The
    /// events know the agent's session and not the login around it, so both
    /// hold: the agent in the login, and the script in the agent's session with
    /// the login beyond it.
    #[test]
    fn a_logins_detached_agent_that_relaunches_as_the_table_is_read_stays_in_the_login() {
        let asid = 100_109;
        let of = |pid, n| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, asid, n]);
        let sshd = |token: ProcessToken, ppid, exec| Running {
            token,
            signing_id: Some("com.apple.sshd-session".into()),
            platform: true,
            exec,
            ..running(token.key.pid, ppid, "/usr/libexec/sshd-session")
        };
        let claude = "/Users/dev/.local/bin/claude";
        let table = [
            Running { token: root(1, 2), ..running(1, 0, "/sbin/launchd") },
            sshd(ProcessToken::from_fields([501, 0, 0, 0, 0, 2363, asid, 2]), 1, true),
            sshd(of(2369, 2), 2363, false),
            Running { token: of(2380, 3), ..running(2380, 1, claude) },
            Running { token: of(2391, 2), npm_lifecycle_event: Some("postinstall".into()), ..running(2391, 2380, "/bin/sh") },
        ];
        for after in [false, true] {
            let mut tr = Tracker::with_handlers(all_rules(), vec![super::sshd()]);
            if after {
                tr.seed(&table);
            }
            tr.on_exec(&exec(of(2380, 2), Some(of(2380, 1)), Some(root(1, 2)), claude));
            tr.on_fork(of(2391, 1), of(2380, 2));
            tr.on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(of(2391, 2), Some(of(2391, 1)), Some(of(2380, 2)), "/bin/sh") });
            tr.on_exec(&exec(of(2380, 3), Some(of(2380, 2)), Some(root(1, 2)), claude));
            if !after {
                tr.seed(&table);
            }
            let at = |token| tr.attribute(token, None).expect("in a session");
            let (login, agent, script) = (at(of(2369, 2)), at(of(2380, 3)), at(of(2391, 2)));
            assert_eq!(agent.session, "2380.2", "after the seed: {after}");
            assert_eq!(agent.outer, Some(Outer { kind: AgentKind::Remote, session: login.session, outside: None }), "after the seed: {after}");
            assert_eq!(script.outer, Some(Outer { kind: AgentKind::ClaudeCode, session: agent.session, outside: Some(AgentKind::Remote) }), "after the seed: {after}");
        }
    }

    /// The events of an image the seed adopted, where they know more than its
    /// audit session shows: a script its agent has left behind stays inside the
    /// agent's session, and a detached process an agent forked in the agent's.
    /// One that forked without its parent known stays in the login.
    #[test]
    fn an_adopted_image_goes_where_its_events_show_it_began() {
        let asid = 100_109;
        let of = |pid, n| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, asid, n]);
        let sshd = |token: ProcessToken, ppid, exec| Running {
            token,
            signing_id: Some("com.apple.sshd-session".into()),
            platform: true,
            exec,
            ..running(token.key.pid, ppid, "/usr/libexec/sshd-session")
        };
        let script = Running { token: of(2391, 2), npm_lifecycle_event: Some("postinstall".into()), ..running(2391, 1, "/bin/sh") };
        let table = [
            Running { token: root(1, 2), ..running(1, 0, "/sbin/launchd") },
            sshd(ProcessToken::from_fields([501, 0, 0, 0, 0, 2363, asid, 2]), 1, true),
            sshd(of(2369, 2), 2363, false),
            Running { token: of(2380, 2), ..running(2380, 2369, "/Users/dev/.local/bin/claude") },
            script,
            Running { token: of(2392, 1), exec: false, ..running(2392, 1, "/usr/bin/left") },
            Running { token: of(2393, 1), exec: false, ..running(2393, 1, "/usr/bin/left") },
        ];
        for after in [false, true] {
            let mut tr = Tracker::with_handlers(all_rules(), vec![super::sshd()]);
            if after {
                tr.seed(&table);
            }
            // npm, which the agent started and which is gone when the table is
            // read, starts the script.
            tr.on_fork(of(2390, 1), of(2380, 2));
            tr.on_exec(&exec(of(2390, 2), Some(of(2390, 1)), Some(of(2380, 2)), "/usr/local/bin/npm"));
            tr.on_fork(of(2391, 1), of(2390, 2));
            tr.on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(of(2391, 2), Some(of(2391, 1)), Some(of(2390, 2)), "/bin/sh") });
            tr.on_fork(of(2392, 1), of(2390, 2));
            tr.on_exit(of(2390, 2).key);
            tr.on_fork(of(2393, 1), of(2398, 2));
            if !after {
                tr.seed(&table);
            }
            let at = |token| tr.attribute(token, None).expect("in a session");
            let (login, agent, script) = (at(of(2369, 2)), at(of(2380, 2)), at(of(2391, 2)));
            assert_eq!(agent.outer.as_ref().map(|o| &o.session), Some(&login.session));
            assert_eq!(script.outer, Some(Outer { kind: AgentKind::ClaudeCode, session: agent.session.clone(), outside: Some(AgentKind::Remote) }), "after the seed: {after}");
            assert_eq!(at(of(2392, 1)), agent, "the agent's own detached fork, after the seed: {after}");
            assert_eq!(at(of(2393, 1)), login, "after the seed: {after}");
        }
        // A login's own session is held inside no other.
        let other = |pid, n| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, 100_200, n]);
        let mut two = table.to_vec();
        two.push(sshd(ProcessToken::from_fields([501, 0, 0, 0, 0, 2463, 100_200, 2]), 1, true));
        two.push(sshd(other(2469, 2), 2463, false));
        let mut tr = Tracker::with_handlers(all_rules(), vec![super::sshd()]);
        tr.seed(&two);
        let second = tr.attribute(other(2469, 2), None).expect("the other login's root");
        assert_eq!((second.kind, second.outer.clone()), (AgentKind::Remote, None));
        assert_eq!(tr.on_fork(of(2393, 1), other(2469, 2)), Some(second));
        // A fork whose parent is known, and outside, as an image was that no
        // event showed to be the login's.
        let mut tr = Tracker::with_handlers(all_rules(), vec![super::sshd()]);
        tr.on_exec(&exec(of(2397, 3), Some(of(2397, 2)), Some(root(1, 2)), "/usr/bin/left"));
        tr.on_fork(of(2393, 1), of(2397, 3));
        tr.seed(&table);
        assert_eq!(tr.attribute(of(2393, 1), None), tr.attribute(of(2369, 2), None), "a fork, in the login still");
    }

    /// A listener as the listing found it, unsigned, at `path`.
    fn heard(key: ProcessKey, path: &str) -> Listener {
        Listener { key, path: path.into(), signing_id: None, team_id: None, platform: false, script: None, file: None }
    }

    /// On Linux a listener's own code is its file again, by device and
    /// inode, and for an interpreter its script as well: a program at its
    /// path that is another file, the same interpreter running another
    /// script, or an image whose file could not be read,
    /// is an exposed root. Seeded the same way.
    #[test]
    fn a_linux_listeners_own_code_is_its_file_by_device_and_inode_and_its_script() {
        let mut tr = Tracker::new(Vec::new());
        tr.seed(&[]);
        let systemd = t(1, 7);
        let at = |token, prior, path: &'static str, file: Option<(u64, u64)>, script: Option<&'static str>| Exec { file, script, ..exec(token, prior, Some(systemd), path) };
        tr.on_exec(&at(t(500, 2), None, "/usr/bin/python3.12", Some((8, 77)), Some("/srv/app.py")));
        tr.on_exec(&at(t(600, 2), None, "/home/dev/bin/api", Some((8, 90)), None));
        let python = Listener { file: Some((8, 77)), script: Some("/srv/app.py".into()), ..heard(k(500, 2), "/usr/bin/python3.12") };
        let api = Listener { file: Some((8, 90)), ..heard(k(600, 2), "/home/dev/bin/api") };
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[python.clone(), api]), 2);
        // The interpreter running its own script again keeps the mark.
        assert_eq!(tr.on_exec(&at(t(500, 3), Some(t(500, 2)), "/usr/bin/python3.12", Some((8, 77)), Some("/srv/app.py"))), None);
        assert_eq!(tr.marked(k(500, 3)), Some(AgentKind::Exposed));
        let child = |tr: &mut Tracker, pid, path: &'static str, file, script| {
            tr.on_fork(t(pid, 1), t(500, 3));
            tr.on_exec(&at(t(pid, 2), Some(t(pid, 1)), path, file, script))
        };
        assert!(child(&mut tr, 501, "/usr/bin/python3.12", Some((8, 77)), Some("/tmp/x.py")).is_some(), "another script is a root");
        assert!(child(&mut tr, 502, "/usr/bin/python3.12", Some((8, 78)), Some("/srv/app.py")).is_some(), "another file at its path is a root");
        assert!(child(&mut tr, 503, "/usr/bin/python3.12", None, Some("/srv/app.py")).is_some(), "a file not read is a root");
        assert!(child(&mut tr, 504, "/bin/sh", Some((8, 10)), None).is_some());
        assert_eq!(child(&mut tr, 505, "/usr/bin/python3.12", Some((8, 77)), Some("/srv/app.py")), None, "its own file and script: its own");
        assert_eq!(tr.marked(k(505, 2)), Some(AgentKind::Exposed));
        // A program with no script: its own file again, by device and inode.
        assert_eq!(tr.on_exec(&at(t(600, 3), Some(t(600, 2)), "/home/dev/bin/api", Some((8, 90)), None)), None);
        tr.on_fork(t(601, 1), t(600, 3));
        assert!(tr.on_exec(&at(t(601, 2), Some(t(601, 1)), "/home/dev/bin/api", Some((8, 91)), None)).is_some(), "rebuilt in its place: another file, a root");
        // Seeded: a running fork of the listener that runs its own code is
        // marked and in no session; its shell, a root.
        let run = |pid, ppid, path: &str, file: Option<(u64, u64)>, script: Option<&str>| Running { file, script: script.map(str::to_owned), ..running(pid, ppid, path) };
        let table = [
            run(1, 0, "/usr/lib/systemd/systemd", Some((8, 1)), None),
            run(700, 1, "/usr/bin/python3.12", Some((8, 77)), Some("/srv/app.py")),
            run(701, 700, "/usr/bin/python3.12", Some((8, 77)), Some("/srv/app.py")),
            run(702, 700, "/bin/sh", Some((8, 10)), None),
        ];
        let mut seeded = Tracker::new(Vec::new());
        seeded.seed_listening(&table, AgentKind::Exposed, &[Listener { key: k(700, 2), ..python }]);
        assert_eq!((seeded.attribute(t(701, 2), None), seeded.marked(k(701, 2))), (None, Some(AgentKind::Exposed)));
        assert_eq!(seeded.attribute(t(702, 2), None).map(|t| t.kind), Some(AgentKind::Exposed));
    }

    /// An exposed session can start a script's session at will, by setting
    /// npm's lifecycle variable before any program; that session, its own below
    /// the exposed one, is held by the stricter of both profiles, so it is
    /// refused the sockets as good as root and has no build of its own, as the
    /// exposed session is.
    #[test]
    fn a_script_an_exposed_session_names_itself_is_held_by_the_stricter_of_both() {
        let mut tr = Tracker::new(vec![RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript }]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let at = |token, prior, path: &'static str, file: Option<(u64, u64)>| Exec { file, ..exec(token, prior, Some(systemd), path) };
        tr.on_exec(&at(t(500, 2), None, "/home/dev/bin/devserver", Some((8, 90))));
        let server = Listener { file: Some((8, 90)), ..heard(k(500, 2), "/home/dev/bin/devserver") };
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[server]), 1);
        tr.on_fork(t(501, 1), t(500, 2));
        let shell = tr.on_exec(&at(t(501, 2), Some(t(501, 1)), "/usr/bin/dash", Some((8, 10)))).expect("an exposed root");
        assert_eq!(shell.kind, AgentKind::Exposed);
        tr.on_fork(t(502, 1), t(501, 2));
        let named = Exec { npm_lifecycle_event: Some("install"), ..at(t(502, 2), Some(t(502, 1)), "/usr/bin/python3.12", None) };
        let inner = tr.on_exec(&named).expect("a script's session of its own");
        assert_eq!((inner.kind, inner.outer.as_ref().map(|o| o.kind)), (AgentKind::InstallScript, Some(AgentKind::Exposed)));
        let (p, outer) = (inner.profile(), shell.profile());
        assert!(p.root_sockets_refused && outer.root_sockets_refused, "the sockets as good as root refused in both");
        assert!(!p.builds_in_project && p.planting_refused && p.asking_refused, "no build of its own");
        assert_eq!(p, AgentKind::InstallScript.profile().stricter(outer));
    }

    /// An install script an agent starts is a session of its own inside the
    /// agent's: refused the sockets as good as root, which the agent's own
    /// session is not.
    #[test]
    fn a_script_an_agent_starts_is_refused_the_sockets_as_good_as_root_and_the_agent_is_not() {
        let rules = vec![
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path("/home/dev/.local/bin/claude".into()) },
        ];
        let mut tr = Tracker::new(rules);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let at = |token, prior, parent, path: &'static str| exec(token, prior, Some(parent), path);
        let agent = tr.on_exec(&at(t(500, 2), None, systemd, "/home/dev/.local/bin/claude")).expect("an agent's root");
        assert_eq!(agent.kind, AgentKind::ClaudeCode);
        tr.on_fork(t(501, 1), t(500, 2));
        let named = Exec { npm_lifecycle_event: Some("install"), ..at(t(501, 2), Some(t(501, 1)), t(500, 2), "/usr/bin/sh") };
        let inner = tr.on_exec(&named).expect("a script's session of its own");
        assert_eq!((inner.kind, inner.outer.as_ref().map(|o| o.kind)), (AgentKind::InstallScript, Some(AgentKind::ClaudeCode)));
        assert!(inner.profile().root_sockets_refused, "the script's session is refused");
        assert!(!agent.profile().root_sockets_refused, "the agent's own is told");
    }

    /// The first exec below a mark of code from outside is a session of the
    /// mark's kind whatever rules it matches, so a listener's own child
    /// executed with a script's marker in its environment, or from a file named
    /// as a Cargo build script's, is an exposed session's root, never a
    /// script's session with no outer one held by a package's looser profile; a
    /// script it then runs nests inside it and is held by the stricter of both.
    /// The same for an agent's root directly below a login's mark.
    #[test]
    fn the_first_exec_below_a_mark_of_code_from_outside_is_a_session_of_its_kind() {
        let rules = vec![
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
            RootRule { kind: AgentKind::BuildScript, matcher: Matcher::CargoBuildScript },
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path("/home/dev/.local/bin/claude".into()) },
        ];
        let mut tr = Tracker::new(rules);
        tr.seed(&[]);
        let systemd = t(1, 7);
        let at = |token, prior, parent, path: &'static str, file: Option<(u64, u64)>| Exec { file, ..exec(token, prior, Some(parent), path) };
        tr.on_exec(&at(t(500, 2), None, systemd, "/home/dev/bin/devserver", Some((8, 90))));
        let server = Listener { file: Some((8, 90)), ..heard(k(500, 2), "/home/dev/bin/devserver") };
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[server]), 1);
        let child = |tr: &mut Tracker, pid, e: Exec<'static>| {
            tr.on_fork(t(pid, 1), t(500, 2));
            tr.on_exec(&Exec { token: t(pid, 2), prior_token: Some(t(pid, 1)), ..e })
        };
        let npm = child(&mut tr, 501, Exec { npm_lifecycle_event: Some("install"), ..at(t(0, 0), None, t(500, 2), "/usr/bin/python3.12", None) }).expect("a root");
        assert_eq!((npm.kind, npm.outer.clone()), (AgentKind::Exposed, None), "npm's variable: an exposed session");
        let cargo = child(&mut tr, 502, at(t(0, 0), None, t(500, 2), "/home/dev/proj/target/debug/build/x-1234/build-script-build", None)).expect("a root");
        assert_eq!((cargo.kind, cargo.outer.clone()), (AgentKind::Exposed, None), "a build script's name: an exposed session");
        let agent = child(&mut tr, 503, at(t(0, 0), None, t(500, 2), "/home/dev/.local/bin/claude", None)).expect("a root");
        assert_eq!(agent.kind, AgentKind::Exposed, "an agent's root: an exposed session, whose rules refuse its start");
        for tag in [&npm, &cargo, &agent] {
            let p = tag.profile();
            assert!(p.root_sockets_refused && !p.builds_in_project && p.planting_refused && p.asking_refused, "{tag:?}");
        }
        // A script that exposed session runs nests inside it, held by the
        // stricter of both.
        tr.on_fork(t(504, 1), t(501, 2));
        let inner = tr.on_exec(&Exec { npm_lifecycle_event: Some("install"), ..at(t(504, 2), Some(t(504, 1)), t(501, 2), "/usr/bin/sh", None) }).expect("a script's session");
        assert_eq!((inner.kind, inner.outer.as_ref().map(|o| o.kind)), (AgentKind::InstallScript, Some(AgentKind::Exposed)));
        assert!(inner.profile().root_sockets_refused && !inner.profile().builds_in_project);
        // No mark: a script's root is a script's session, as before.
        tr.on_fork(t(600, 1), systemd);
        let plain = tr.on_exec(&Exec { npm_lifecycle_event: Some("install"), ..at(t(600, 2), Some(t(600, 1)), systemd, "/usr/bin/sh", None) }).expect("a script's session");
        assert_eq!((plain.kind, plain.outer), (AgentKind::InstallScript, None));
    }

    /// A listener marked until a listing judges it (Linux's system unit
    /// whose package was not known at its listen) has its listing's mark
    /// taken away, and with it every copy its forks took meanwhile, a
    /// prefork server's workers among them: a handler's mark and one in a
    /// session are not; what it started meanwhile stays in its sessions.
    #[test]
    fn a_listed_mark_alone_is_taken_away_and_its_sessions_stay() {
        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd_on_linux()]);
        tr.seed(&[]);
        let systemd = t(1, 7);
        tr.on_exec(&exec(t(900, 2), None, Some(systemd), "/usr/sbin/cupsd"));
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[heard(k(900, 2), "/usr/sbin/cupsd")]), 1);
        tr.on_fork(t(901, 1), t(900, 2));
        let child = tr.on_exec(&exec(t(901, 2), Some(t(901, 1)), Some(t(900, 2)), "/bin/sh")).expect("a root meanwhile");
        tr.on_fork(t(902, 1), t(900, 2));
        // A worker's own fork, and a worker that ran its own code again.
        tr.on_fork(t(904, 1), t(902, 1));
        tr.on_fork(t(905, 1), t(900, 2));
        assert_eq!(tr.on_exec(&exec(t(905, 2), Some(t(905, 1)), Some(t(900, 2)), "/usr/sbin/cupsd")), None, "its own code");
        assert!(tr.unmark_listener(k(900, 2)));
        assert_eq!(
            (tr.marked(k(900, 2)), tr.marked(k(902, 1)), tr.marked(k(904, 1)), tr.marked(k(905, 2))),
            (None, None, None, None),
            "every fork's copy goes with it"
        );
        tr.on_fork(t(906, 1), t(902, 1));
        assert_eq!(tr.on_exec(&exec(t(906, 2), Some(t(906, 1)), Some(t(902, 1)), "/usr/lib/cgi-bin/x")), None, "a worker's child: the developer's");
        assert_eq!(tr.attribute(t(901, 2), None), Some(child), "its session stays");
        tr.on_fork(t(903, 1), t(900, 2));
        assert_eq!(tr.on_exec(&exec(t(903, 2), Some(t(903, 1)), Some(t(900, 2)), "/bin/sh")), None, "unmarked: its children are the developer's");
        assert!(!tr.unmark_listener(k(900, 2)), "nothing left to take");
        // A listener that executed its own code again between its mark and the
        // listing that settles it is unmarked by its new image, with every copy
        // its forks took, before and after.
        tr.on_exec(&exec(t(910, 2), None, Some(systemd), "/usr/sbin/cupsd"));
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &[heard(k(910, 2), "/usr/sbin/cupsd")]), 1);
        tr.on_fork(t(911, 1), t(910, 2));
        assert_eq!(tr.on_exec(&exec(t(910, 3), Some(t(910, 2)), Some(systemd), "/usr/sbin/cupsd")), None, "its own code again");
        tr.on_fork(t(912, 1), t(910, 3));
        assert!(tr.unmark_listener(k(910, 3)), "unmarked by its new image");
        assert_eq!((tr.marked(k(910, 3)), tr.marked(k(911, 1)), tr.marked(k(912, 1))), (None, None, None), "and every fork's copy");
        // sshd's mark is the remote kind's handler's, never the listing's.
        tr.on_exec(&exec(t(800, 2), None, Some(systemd), "/usr/sbin/sshd"));
        assert!(!tr.unmark_listener(k(800, 2)));
        assert_eq!(tr.marked(k(800, 2)), Some(AgentKind::Remote));
        // The seed with sessions opened and listeners given at once.
        let table = [running(1, 0, "/usr/lib/systemd/systemd"), running(950, 1, "/usr/bin/python3"), running(951, 950, "/bin/sh")];
        let mut seeded = Tracker::new(Vec::new());
        seeded.seed_with_listening(&table, &[], AgentKind::Exposed, &[heard(k(950, 2), "/usr/bin/python3")]);
        assert_eq!(seeded.attribute(t(951, 2), None).map(|t| t.kind), Some(AgentKind::Exposed));
    }

    /// A listener's own code keeps its mark rather than starting a session, as
    /// a content handler's helpers do: for one signed by a team, any image of
    /// that team, an ordinary application's helpers among them; for one of
    /// Apple's, its own signing identifier running the same script; for any
    /// other, its own path, so that one that executes itself again stays the
    /// listener. Anything else it, or its own code, executes is an exposed
    /// root.
    #[test]
    fn a_listeners_own_code_keeps_its_mark_and_anything_else_is_a_root() {
        let mut tr = Tracker::new(Vec::new());
        tr.seed(&[]);
        let launchd = t(1, 7);
        let team = |token, prior, path: &'static str, team: &'static str| Exec {
            signing_id: Some("com.example.app.helper"),
            team_id: Some(team),
            ..exec(token, prior, Some(launchd), path)
        };
        tr.on_exec(&team(t(1000, 2), None, "/Applications/App.app/Contents/MacOS/App", "ABCDE12345"));
        tr.on_exec(&exec(t(1100, 2), None, Some(launchd), "/Users/e2/bin/api"));
        tr.on_exec(&Exec { signing_id: Some("com.apple.python3"), platform: true, script: Some("/srv/app.py"), ..exec(t(1200, 2), None, Some(launchd), "/usr/bin/python3") });
        let listeners = [
            Listener {
                key: k(1000, 2),
                path: "/Applications/App.app/Contents/MacOS/App".into(),
                signing_id: Some("com.example.app".into()),
                team_id: Some("ABCDE12345".into()),
                platform: false,
                script: None,
                file: None,
            },
            heard(k(1100, 2), "/Users/e2/bin/api"),
            Listener {
                key: k(1200, 2),
                path: "/usr/bin/python3".into(),
                signing_id: Some("com.apple.python3".into()),
                team_id: None,
                platform: true,
                script: Some("/srv/app.py".into()),
                file: None,
            },
        ];
        assert_eq!(tr.set_listeners(AgentKind::Exposed, &listeners), 3);
        // The application's helper, of its own team: no session, marked.
        tr.on_fork(t(1001, 1), t(1000, 2));
        assert_eq!(tr.on_exec(&team(t(1001, 2), Some(t(1001, 1)), "/Applications/App.app/Contents/Frameworks/Helper", "ABCDE12345")), None);
        assert_eq!(tr.marked(k(1001, 2)), Some(AgentKind::Exposed));
        tr.on_fork(t(1002, 1), t(1001, 2));
        assert!(tr.on_exec(&exec(t(1002, 2), Some(t(1002, 1)), Some(t(1001, 2)), "/bin/sh")).is_some(), "the helper's shell is a root");
        tr.on_fork(t(1003, 1), t(1000, 2));
        assert!(tr.on_exec(&team(t(1003, 2), Some(t(1003, 1)), "/opt/other", "FGHIJ67890")).is_some(), "another team's program is a root");
        // The unsigned listener executing itself again stays the listener.
        assert_eq!(tr.on_exec(&exec(t(1100, 3), Some(t(1100, 2)), Some(launchd), "/Users/e2/bin/api")), None);
        assert_eq!(tr.marked(k(1100, 3)), Some(AgentKind::Exposed));
        tr.on_fork(t(1101, 1), t(1100, 3));
        assert!(tr.on_exec(&exec(t(1101, 2), Some(t(1101, 1)), Some(t(1100, 3)), "/Users/e2/bin/other")).is_some());
        // Its own file again, whatever script lineage or the listing found
        // it running, which they read in different ways: a Python that is
        // no platform binary and has no team, executing itself again by its
        // own path, as the exposed check's stand-in does. A launcher at
        // another path is not its own file.
        let clt = "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python";
        tr.on_exec(&Exec { signing_id: Some("com.apple.python3"), ..exec(t(1400, 2), None, Some(launchd), clt) });
        let server = Listener {
            key: k(1400, 2),
            path: clt.into(),
            signing_id: Some("com.apple.python3".into()),
            team_id: None,
            platform: false,
            script: Some("/srv/serve.py".into()),
            file: None,
        };
        tr.set_listeners(AgentKind::Exposed, std::slice::from_ref(&server));
        assert_eq!(tr.marked(k(1400, 2)), Some(AgentKind::Exposed));
        assert_eq!(tr.on_exec(&Exec { signing_id: Some("com.apple.python3"), ..exec(t(1400, 3), Some(t(1400, 2)), Some(launchd), clt) }), None);
        assert_eq!(tr.marked(k(1400, 3)), Some(AgentKind::Exposed));
        let launcher = Exec {
            signing_id: Some("com.apple.python3"),
            script: Some("/srv/serve.py"),
            ..exec(t(1400, 4), Some(t(1400, 3)), Some(launchd), "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9")
        };
        assert!(tr.on_exec(&launcher).is_some(), "a launcher at another path is not its own file");
        // Apple's interpreter: the same script is its own, another is not.
        let python = |token, prior, script: &'static str| Exec {
            signing_id: Some("com.apple.python3"),
            platform: true,
            script: Some(script),
            ..exec(token, prior, Some(launchd), "/Library/Developer/CommandLineTools/usr/bin/python3")
        };
        assert_eq!(tr.on_exec(&python(t(1200, 3), Some(t(1200, 2)), "/srv/app.py")), None);
        assert_eq!(tr.marked(k(1200, 3)), Some(AgentKind::Exposed));
        tr.on_fork(t(1201, 1), t(1200, 3));
        assert!(tr.on_exec(&python(t(1201, 2), Some(t(1201, 1)), "/tmp/other.py")).is_some(), "another script is a root");
    }

    /// The seed marks a running sshd-session by its identity, and its fork
    /// that runs as the account is a remote login's root, with the shell it
    /// ran before `guardd` started, and what that runs, in its session;
    /// sshd-session's first process, root, and sshd-auth, sshd's own account,
    /// stay marked and in none.
    #[test]
    fn the_seed_finds_a_remote_login_already_running() {
        let apple = |token: ProcessToken, ppid, path: &str, id: &str, exec| Running {
            token,
            signing_id: Some(id.into()),
            platform: true,
            exec,
            ..running(token.key.pid, ppid, path)
        };
        let table = [
            running(1, 0, "/sbin/launchd"),
            apple(root(2363, 2), 1, "/usr/libexec/sshd-session", "com.apple.sshd-session", true),
            apple(as_uid(75, 2366, 2), 2363, "/usr/libexec/sshd-auth", "com.apple.sshd-auth", true),
            apple(as_uid(501, 2369, 2), 2363, "/usr/libexec/sshd-session", "com.apple.sshd-session", false),
            apple(as_uid(501, 2370, 2), 2369, "/bin/zsh", "com.apple.zsh", true),
            apple(as_uid(501, 2371, 2), 2370, "/bin/cat", "com.apple.cat", true),
        ];
        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd()]);
        let seeded = tr.seed(&table);
        assert_eq!((seeded.tagged, seeded.roots), (3, 1));
        let login = tr.attribute(as_uid(501, 2369, 2), None).expect("sshd's process for the account is the root");
        assert_eq!((login.kind, login.root_token), (AgentKind::Remote, as_uid(501, 2369, 2)));
        assert_eq!(tr.attribute(as_uid(501, 2370, 2), None), Some(login.clone()));
        assert_eq!(tr.attribute(as_uid(501, 2371, 2), None), Some(login));
        for token in [root(2363, 2), as_uid(75, 2366, 2)] {
            assert_eq!(tr.attribute(token, None), None, "{token:?}");
            assert_eq!(tr.marked(token.key), Some(AgentKind::Remote), "{token:?}");
        }
        // With no handler, the seed is as it always was.
        let mut plain = Tracker::new(Vec::new());
        assert_eq!(plain.seed(&table).tagged, 0);
    }

    /// A session with its agent, `200.2`, and a shell forked from it,
    /// `300.1`, for the departed images' tests.
    fn session_with_shell() -> (Tracker, AgentTag, ProcessToken) {
        let mut tr = Tracker::new(rules());
        tr.seed(&[]);
        tr.on_fork(t(200, 1), t(100, 1));
        let tag = tr.on_exec(&exec(t(200, 2), Some(t(200, 1)), Some(t(100, 1)), "/bin/claude")).expect("claude starts a session");
        let shell = t(300, 1);
        assert_eq!(tr.on_fork(shell, t(200, 2)), Some(tag.clone()));
        (tr, tag, shell)
    }

    /// A session ends with its last process, whichever that is; a script's
    /// inside it ends by itself, and a process of no session ends none.
    #[test]
    fn a_session_ends_with_its_last_process() {
        let (mut tr, tag, shell) = session_with_shell();
        tr.rules.push(RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript });
        tr.on_fork(t(400, 1), t(100, 1));
        assert_eq!(tr.on_exit(t(400, 1).key), None, "of no session");
        tr.on_fork(t(301, 1), shell);
        let script = tr.on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), ..exec(t(301, 2), Some(t(301, 1)), Some(shell), "/bin/sh") }).expect("a script's session");
        assert_ne!(script.session, tag.session);
        assert_eq!(tr.on_exit(t(200, 2).key), None, "its root, its shell still running");
        assert_eq!(tr.on_exit(t(301, 2).key), Some(script));
        assert_eq!(tr.on_exit(shell.key), Some(tag));
        assert_eq!(tr.on_exit(shell.key), None, "told once");
    }

    /// A pid alone finds its latest image, in a session or in none, and one
    /// that ended for the grace after; a pid never seen finds nothing.
    #[test]
    fn a_pid_finds_its_latest_image_and_one_lately_ended() {
        let mut t = Tracker::new(vec![RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::SigningId("com.anthropic.claude-code".into()) }]);
        let tok = ProcessToken::for_test;
        let exec = Exec { token: tok(10, 1), prior_token: None, parent_token: None, path: "/usr/local/bin/claude", signing_id: Some("com.anthropic.claude-code"), team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, file: None };
        assert!(t.on_exec(&exec).is_some());
        t.on_exec(&Exec { token: tok(20, 1), path: "/bin/zsh", signing_id: None, ..exec });
        t.on_fork(tok(11, 1), tok(10, 1));
        t.on_exec(&Exec { token: tok(11, 2), prior_token: Some(tok(11, 1)), path: "/usr/bin/nc", signing_id: None, ..exec });
        t.on_exit(tok(11, 2).key);
        let now = std::time::Instant::now();
        let ask = HashSet::from([10, 11, 20, 30]);
        let found = t.by_pid(&ask, now);
        assert_eq!(found[&10].as_ref().unwrap().0, tok(10, 1).key);
        assert_eq!(found[&11].as_ref().unwrap().0, tok(11, 2).key);
        assert_eq!((found.get(&20), found.get(&30)), (Some(&None), None));
        let later = t.by_pid(&ask, now + DEPARTED_GRACE + std::time::Duration::from_secs(1));
        assert!(later.contains_key(&10) && !later.contains_key(&11));
        // The pid is another program's now.
        t.on_exec(&Exec { token: tok(11, 9), path: "/bin/zsh", signing_id: None, ..exec });
        assert_eq!(t.by_pid(&ask, now).get(&11), Some(&None));
    }

    /// An exec commits before a question about the old image is asked. The live
    /// tree has lost the old image, as it should; the departed images still
    /// find it in its session, by its own key, for the grace and no longer.
    #[test]
    fn an_image_replaced_by_an_exec_is_still_found_in_its_session_for_the_grace() {
        let (mut tr, tag, shell) = session_with_shell();
        tr.on_exec(&exec(t(300, 2), Some(shell), Some(t(200, 2)), "/usr/bin/curl"));
        let now = std::time::Instant::now();
        assert_eq!(tr.attribute(shell, None), None, "the live tree has lost it");
        assert_eq!(tr.attribute_recent(shell, None, now), Recent::Session(tag.clone()));
        assert_eq!(tr.attribute_recent(t(300, 2), None, now), Recent::Session(tag.clone()), "the new image as ever");
        let after = now + DEPARTED_GRACE + std::time::Duration::from_secs(1);
        assert_eq!(tr.attribute_recent(shell, None, after), Recent::Unknown);
        assert_eq!((tr.placed(shell.key), tr.placed_recent(shell.key, now), tr.placed_recent(shell.key, after)), (None, Some(Some(tag.clone())), None));
        assert_eq!(tr.placed_recent(t(300, 2).key, after), Some(Some(tag)), "one still recorded has no grace to outlive");
        tr.on_fork(t(400, 1), t(100, 1));
        tr.on_exit(t(400, 1).key);
        assert_eq!(tr.placed_recent(t(400, 1).key, now), None, "one that ended outside every session is not recorded");
    }

    /// Two messages lost in a row: the notice of an exec, and the request for
    /// the next, or neither of the second's. A session's root, whose parent is
    /// the developer's shell, and its orphan, whose parent is launchd, stay in
    /// the session, and the developer's own process outside every one.
    #[test]
    fn an_exec_whose_notice_is_lost_keeps_its_session_through_the_next() {
        for asked in [true, false] {
            let (mut tr, tag, shell) = session_with_shell();
            tr.on_fork(t(400, 1), t(100, 1));
            for (from, parent, session) in [(t(200, 2), t(100, 1), true), (shell, t(1, 1), true), (t(400, 1), t(100, 1), false)] {
                let image = |n| t(from.key.pid, from.key.generation + n);
                let want = session.then(|| tag.clone());
                assert_eq!(tr.on_auth_exec(&exec(image(1), Some(from), Some(parent), "/bin/sh")), want);
                if asked {
                    assert_eq!(tr.on_auth_exec(&exec(image(2), Some(image(1)), Some(parent), "/usr/bin/nc")), want, "asked");
                }
                assert_eq!(tr.on_exec(&exec(image(2), Some(image(1)), Some(parent), "/usr/bin/nc")), want, "asked {asked}");
                assert_eq!(tr.placed(image(2).key), Some(want), "asked {asked}");
                assert!(!tr.recorded(from.key) && !tr.recorded(image(1).key), "asked {asked}: nothing left of what it was");
                assert!(!tr.is_own(image(2).key) && tr.pending.is_empty());
                let now = std::time::Instant::now();
                assert_eq!(tr.placed_recent(image(1).key, now).is_some(), session, "found for a while, as one whose notice came");
            }
        }
    }

    /// The image itself, its notice lost and its next exec refused: in the
    /// session still, and nothing its request showed of it is lost, nor is it
    /// taken for the session's own agent.
    #[test]
    fn an_image_whose_notice_was_lost_is_committed_as_its_request_said() {
        let (mut tr, tag, _) = session_with_shell();
        let (image, next) = (t(200, 3), t(200, 4));
        let loaded = Exec { dyld_env: true, ..exec(image, Some(t(200, 2)), Some(t(100, 1)), "/bin/claude") };
        assert_eq!(tr.on_auth_exec(&loaded), Some(tag.clone()));
        tr.on_auth_exec(&exec(next, Some(image), Some(t(100, 1)), "/bin/refused"));
        assert_eq!(tr.placed(image.key), Some(Some(tag)));
        assert!(!tr.is_own(image.key) && tr.started_with_dyld(image.key));

        let mut tr = Tracker::with_handlers(Vec::new(), vec![sshd()]);
        tr.seed(&[]);
        let of = |n| root(500, n);
        let sshd_exec = |token, prior| Exec { signing_id: Some("com.apple.sshd-session"), platform: true, ..exec(token, prior, Some(t(1, 2)), "/usr/libexec/sshd-session") };
        tr.on_auth_exec(&sshd_exec(of(2), Some(of(1))));
        let mark = tr.marked(of(2).key);
        assert!(mark.is_some());
        tr.on_auth_exec(&exec(of(3), Some(of(2)), Some(t(1, 2)), "/bin/refused"));
        assert_eq!(tr.marked(of(2).key), mark, "sshd's own image, marked still");
    }

    /// An exec that was refused leaves its pending entry, and the next exec
    /// is from the image that carried on: the refused one is never recorded.
    #[test]
    fn a_refused_exec_is_not_taken_for_one_whose_notice_was_lost() {
        let (mut tr, tag, shell) = session_with_shell();
        tr.on_auth_exec(&exec(t(300, 2), Some(shell), Some(t(200, 2)), "/bin/refused"));
        assert_eq!(tr.on_exec(&exec(t(300, 3), Some(shell), Some(t(200, 2)), "/bin/sh")), Some(tag));
        assert!(!tr.recorded(t(300, 2).key) && !tr.recorded(shell.key));
    }

    /// The same for an image that ended, and for one whose exec was still
    /// pending when it ended, which takes the image it replaced with it.
    #[test]
    fn an_image_that_ended_is_still_found_in_its_session_for_the_grace() {
        let (mut tr, tag, shell) = session_with_shell();
        tr.on_exit(shell.key);
        let now = std::time::Instant::now();
        assert_eq!(tr.attribute(shell, None), None);
        assert_eq!(tr.attribute_recent(shell, None, now), Recent::Session(tag.clone()));

        let other = t(301, 1);
        tr.on_fork(other, t(200, 2));
        tr.on_auth_exec(&exec(t(301, 2), Some(other), Some(t(200, 2)), "/usr/bin/curl"));
        tr.on_exit(t(301, 2).key);
        assert_eq!(tr.attribute_recent(other, None, now), Recent::Session(tag.clone()), "the image the pending exec replaced");
        assert_eq!(tr.attribute_recent(t(301, 2), None, now), Recent::Session(tag), "the pending image itself");
    }

    /// Only images in a session are kept: the developer's own are not, and
    /// stay as unknown as they always were once gone. Recorded images are
    /// told apart from unknown ones, and a parent is asked only after the
    /// image's own key.
    #[test]
    fn only_session_images_depart_and_the_parent_is_asked_last() {
        let (mut tr, tag, _shell) = session_with_shell();
        let own = t(500, 1);
        tr.on_fork(own, t(100, 1));
        assert_eq!(tr.attribute_recent(own, None, std::time::Instant::now()), Recent::Outside);
        tr.on_exit(own.key);
        let now = std::time::Instant::now();
        assert_eq!(tr.attribute_recent(own, None, now), Recent::Unknown);
        assert_eq!(tr.attribute_recent(t(600, 1), Some(t(200, 2)), now), Recent::Session(tag), "an unrecorded child of the session's agent");
        assert_eq!(tr.attribute_recent(t(600, 1), Some(t(100, 1)), now), Recent::Unknown, "a parent never recorded either");
    }

    /// The departed images are bounded. A session that executes more than
    /// [`DEPARTED_MOST`] images cannot push its own out of sight: once one
    /// was forgotten for room, an image found nowhere is in doubt for the
    /// grace, not taken for one outside any session.
    #[test]
    fn a_flood_of_departures_leaves_doubt_not_an_outside_answer() {
        let (mut tr, tag, shell) = session_with_shell();
        tr.on_exit(shell.key);
        let now = std::time::Instant::now();
        for pid in 0..DEPARTED_MOST as u32 {
            let child = t(10_000 + pid, 1);
            tr.on_fork(child, t(200, 2));
            tr.on_exit(child.key);
        }
        assert!(tr.departed.by_key.len() <= DEPARTED_MOST);
        assert_eq!(tr.attribute_recent(shell, None, now), Recent::Doubt, "forgotten for room, so in doubt");
        assert_eq!(tr.attribute_recent(t(10_000 + DEPARTED_MOST as u32 - 1, 1), None, now), Recent::Session(tag));
        assert_eq!(tr.attribute_recent(t(100, 1), None, now), Recent::Doubt, "any image found nowhere, for the grace");
        let later = std::time::Instant::now() + DEPARTED_GRACE + std::time::Duration::from_secs(1);
        assert_eq!(tr.attribute_recent(shell, None, later), Recent::Unknown, "the doubt ends with the grace");
    }

    #[test]
    fn the_tracker_says_when_it_is_seeded() {
        let mut tr = Tracker::new(rules());
        assert!(!tr.is_seeded() && tr.seeded_at().is_none());
        let before = std::time::Instant::now();
        tr.seed(&[]);
        let at = tr.seeded_at().expect("seeded");
        assert!(tr.is_seeded() && at >= before);
        tr.seed(&[]);
        assert_eq!(tr.seeded_at(), Some(at), "the first seed's time is kept");
    }
}
