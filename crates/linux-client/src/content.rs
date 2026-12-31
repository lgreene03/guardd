//! The content kind on Linux, behind `--content-sessions`, off by
//! default: what a handler the
//! configuration names starts that is neither its own code, a child on its
//! list, nor another handler's own image is the root of a content session.
//! A mediator, which starts programs for a confined application, is named
//! as a handler too.
//!
//! A handler is named by its packaged files: `--handler NAME=own:PATH` for each
//! of its own images and `--handler NAME=child:PATH` for a program it may start
//! that is no root, NAME grouping the lines of one handler. A path is taken
//! only where it is its own real path, a program and not a script, root's alone
//! down every folder, and a package's file; never a shell, an interpreter, a
//! general tool, the system's loader or a multi-call program, whose work is
//! whatever it is given (`policy::grant`). Each image is matched at each
//! exec by its path and by the device and inode the path names now
//! (`lineage::Matcher::Packaged`): read and checked at the daemon's start,
//! and again where an exec at the path runs another file that the path now
//! names, as after an upgrade (`procs::Procs::use_packaged`).

/// What a `--handler` line's image is to its handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// One of a handler's own images (`own`).
    Own,
    /// A program on its list of children, no root (`child`).
    Child,
    /// One of a mediator's own images (`mediator`): what a mediator runs,
    /// its own image past its first included, is always a root, since its
    /// caller chooses it.
    Mediator,
}

/// One `--handler` line: the handler's name, what the image is to it, and
/// the image's path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub name: String,
    pub role: Role,
    pub path: String,
}

impl Image {
    /// The line as `--handler` takes it.
    pub fn line(&self) -> String {
        let role = match self.role {
            Role::Own => "own",
            Role::Child => "child",
            Role::Mediator => "mediator",
        };
        format!("{}={role}:{}", self.name, self.path)
    }

    /// Whether the image is one of its handler's own, a mediator's included.
    pub fn own(&self) -> bool {
        self.role != Role::Child
    }
}

/// The most handlers named: lineage keeps an image's matches as one bit for
/// each, and one place is the remote kind's.
pub const MAX_HANDLERS: usize = lineage::MAX_HANDLERS - 1;

/// The longest name and path a line may give.
const MAX_NAME: usize = 64;
const MAX_PATH: usize = 4096;

/// A `--handler` line's form alone: `NAME=own:PATH` or `NAME=child:PATH`,
/// NAME of letters, digits, dots, hyphens and underscores, PATH absolute,
/// of letters, digits and `/ . _ + -` alone, with no `.` or `..` part, no
/// empty part, and not a folder's; and the program at PATH, by its file
/// name, none that runs or reads whatever it is given.
pub fn parse_handler(s: &str) -> Result<Image, String> {
    let bad = || format!("--handler {s:?} is not NAME=own:PATH, NAME=child:PATH or NAME=mediator:PATH, PATH a program's absolute path");
    let (name, rest) = s.split_once('=').ok_or_else(bad)?;
    if name.is_empty() || name.len() > MAX_NAME || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
        return Err(bad());
    }
    let (role, path) = rest.split_once(':').ok_or_else(bad)?;
    let role = match role {
        "own" => Role::Own,
        "child" => Role::Child,
        "mediator" => Role::Mediator,
        _ => return Err(bad()),
    };
    // A plain absolute path, so that it reads as the kernel names the file
    // at an exec, which is its real path; of letters, digits and `/ . _ +
    // -` alone, so that nothing a configuration file or a unit's command
    // line reads, white space, `%`, `$`, a quote, `\`, `;`, `=` or `:`, can
    // split, expand or hide it.
    let plain = path.len() <= MAX_PATH
        && path.starts_with('/')
        && !path.ends_with('/')
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'+' | b'-'))
        && path[1..].split('/').all(|part| !part.is_empty() && part != "." && part != "..");
    if !plain {
        return Err(bad());
    }
    if let Some(what) = refused_program(path) {
        return Err(format!(
            "--handler {s:?} names {what}: never a shell, an interpreter, a general tool, a deputy, the system's loader, a shared library or a multi-call program, \
             which would run or read whatever it is given unjudged"
        ));
    }
    Ok(Image { name: name.to_owned(), role, path: path.to_owned() })
}

/// Why the program at `path` may never be a handler's image, by its file
/// name, or None: a shell or an interpreter, which runs in its own process
/// whatever it is given; a general tool, which prints, copies, edits or
/// sends whatever file it is pointed at (`policy::grant`); the system's
/// loader, which runs any program in its own process; and a multi-call
/// program such as busybox, which is all of those by another name.
pub fn refused_program(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    // A program by its own name, and by the part before an architecture's
    // or a build's suffix, `perl5.38-x86_64-linux-gnu` and `emacs-gtk` as
    // Debian names them.
    let mut names = policy::grant::known_as(Some(name), None);
    if let Some((before, _)) = name.split_once('-') {
        names.extend(policy::grant::known_as(Some(before), None));
    }
    // By its name, or with a version taken off, so `mksh-static` or `R` and
    // `m4` as they are.
    let listed = |list: &[&str]| {
        names.iter().any(|n| list.contains(&n.as_str()) || list.contains(&n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')))
    };
    if policy::grant::interpreter(&names) || listed(&LINUX_RUNNERS) {
        return Some("a shell or an interpreter");
    }
    // `policy::grant`'s uploaders, which send what they are given.
    if policy::grant::uploader(&names) {
        return Some("an uploader, which sends what it is given");
    }
    // `vim.basic` is vim, as Debian's alternatives name its builds.
    let stem = name.split(['.', '-']).next().unwrap_or(name).to_ascii_lowercase();
    if policy::grant::general_tool(&names) || policy::grant::general_tool(std::slice::from_ref(&stem)) || listed(&LINUX_TOOLS) || LINUX_TOOLS.contains(&stem.as_str()) {
        return Some("a general tool");
    }
    // A deputy by its whole name, or with a version taken off, so that a
    // mediator named for its own helper, `flatpak-session-helper`, is not
    // the `flatpak` command.
    let lower = name.to_ascii_lowercase();
    if DEPUTIES.contains(&lower.as_str()) || DEPUTIES.contains(&lower.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')) {
        return Some("a deputy, which has a service outside every session act for it");
    }
    if lower.starts_with("ld-") || lower.starts_with("ld.so") || lower.starts_with("ld64.so") || lower.ends_with(".so") || lower.contains(".so.") {
        return Some("the system's loader or a shared library");
    }
    if MULTI_CALL.contains(&stem.as_str()) {
        return Some("a multi-call program");
    }
    None
}

/// Programs that read, write, convert or send whatever file or address
/// they are given in their own process, that `policy::grant`'s general
/// tools, made for the Mac, do not name, in lower case, by the name before
/// a hyphen too: GLib's `gio`, `find`, media and image tools, OpenSSH's
/// programs, the file tools that remove, link, change or truncate, printing,
/// the clipboards, and the user emulators; and mail and web clients, XML
/// processors, the keyring tools and a file manager that read, write or send
/// any file.
const LINUX_TOOLS: [&str; 41] = [
    "gio", "find", "ffmpeg", "ffplay", "ffprobe", "gst", "convert", "magick", "mogrify", "composite", "ssh", "rm", "ln", "chmod", "chown", "chgrp",
    "truncate", "shred", "unlink", "touch", "mkdir", "lp", "lpr", "xclip", "xsel", "wl", "qemu", "curlie", "httpie", "aria2c", "mutt", "neomutt",
    "s-nail", "msmtp", "lynx", "w3m", "xsltproc", "xmllint", "secret-tool", "keyctl", "mc",
];

/// Deputies: programs that ask a service outside every session to run a
/// program, write a setting or schedule a job, or that run one as another
/// account, so that what they are given runs in no session; and the desktop's
/// and the developer's own deputies, the keystroke tools, and container and
/// virtual machine tools. In lower case, by the whole name.
const DEPUTIES: [&str; 47] = [
    "systemd", "systemd-run", "systemctl", "gdbus", "busctl", "dbus-send", "dbus-launch", "dbus-run-session", "gtk-launch", "tmux", "screen",
    "snap", "flatpak", "flatpak-spawn", "pkexec", "sudo", "su", "doas", "run0", "crontab", "at", "batch", "dconf", "gsettings", "kde-open",
    "kioclient", "kstart", "runuser", "nsenter", "chroot", "machinectl", "xdg-open", "gapplication", "dbus-update-activation-environment",
    "gnome-terminal", "nautilus", "loginctl", "systemd-mount", "systemd-tmpfiles", "pactl", "xdotool", "ydotool", "wtype", "podman", "virsh", "lxc",
    "incus",
];

/// Programs that are every tool by the name they are called by.
const MULTI_CALL: [&str; 2] = ["busybox", "toybox"];

/// Shells and interpreters Ubuntu ships that `policy::grant`'s lists, made
/// for the Mac, do not name, in lower case: the restricted bash and other
/// shells in its archive; GNOME's JavaScript, which the desktop runs; R;
/// and programs that run code they are given in their own process, a
/// debugger's scripts and m4's commands among them; and a converter's
/// filters, a 3D suite's scripts, TeX, Mono and the tracers. A media viewer is
/// left: it handles untrusted content by its nature, as a handler does.
const LINUX_RUNNERS: [&str; 27] = [
    "rbash", "mksh", "posh", "yash", "lksh", "oksh", "loksh", "elvish", "nu", "xonsh", "rc", "gjs", "cjs", "r", "gdb", "m4", "octave", "pypy", "gs",
    "ghostscript", "pandoc", "blender", "luatex", "mono", "strace", "perf", "bpftrace",
];

/// The archive sections, as dpkg's status gives a package's, whose
/// programs run code they are given: shells, interpreters, development and
/// debugging tools, emulators of other systems, version control, and each
/// language's own section (Debian's sections as recalled, unverified here).
/// A program of such a package is refused whatever its name, the editors',
/// TeX's and Mono's among them.
const REFUSED_SECTIONS: [&str; 23] = [
    "shells", "interpreters", "devel", "libdevel", "debug", "otherosfs", "vcs", "perl", "python", "ruby", "javascript", "lisp", "haskell", "ocaml",
    "java", "golang", "rust", "php", "gnu-r", "math", "editors", "tex", "cli-mono",
];

/// `--check-handler LINE`: whether `line` is a handler's line the daemon
/// would take ([`parse_handler`]) naming a file it would mark by
/// ([`verify`]), and if so what was found; if not, why. The installer asks
/// it of each line before it stops anything, as `guardd --check-handler`
/// is asked on the Mac.
pub fn check_handler(line: &str, files: &dyn Files) -> Result<String, Refused> {
    let image = parse_handler(line).map_err(Refused::Line)?;
    let (_, package) = verify(&image.path, files).map_err(|e| Refused::File(format!("--handler {line:?}: {e}")))?;
    Ok(format!("{}: {}, of the package {package}, is a program of root's alone down every folder", image.line(), image.path))
}

/// Why `--check-handler` refuses a line: the line itself, its form or the
/// program it names, so that `guardd-linux` would not start with it; or the
/// file now at its path, which the daemon would keep unconfirmed, marking
/// by the path alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    Line(String),
    File(String),
}

impl Refused {
    /// The words of the refusal.
    pub fn words(&self) -> &str {
        match self {
            Refused::Line(w) | Refused::File(w) => w,
        }
    }
}

/// What a handler's image is checked by, the real file system's in the
/// daemon ([`Real`]) and a stand-in's in tests.
pub trait Files {
    /// The path with every link resolved, None if it cannot be.
    fn real_path(&self, path: &str) -> Option<String>;
    /// Whether it is a regular file with an execute bit.
    fn program(&self, path: &str) -> bool;
    /// Whether its first bytes are `#!`, a script's.
    fn script(&self, path: &str) -> bool;
    /// Whether it and every folder above it are root's and writable by no
    /// one else.
    fn roots_alone(&self, path: &str) -> bool;
    /// The package whose list of files names it, by either of its paths
    /// under Ubuntu's merged `/usr`, None if none does.
    fn package(&self, path: &str) -> Option<String>;
    /// Its file by device and inode, as the kernel and Guard's BPF programs
    /// name it (`outside::ident`).
    fn ident(&self, path: &str) -> Option<lineage::FileId>;
    /// Whether it is set-user-ID or set-group-ID, or has file capabilities,
    /// or whether that cannot be read.
    fn privileged(&self, _path: &str) -> bool {
        false
    }
    /// The archive section dpkg's status gives `package`, `AREA/` taken
    /// off, None if it gives none.
    fn section(&self, _package: &str) -> Option<String> {
        None
    }
}

/// Whether the file at `path` may be a handler's image now, and if so its
/// file by device and inode and the package that owns it: its own real
/// path, a program and no script, root's alone down every folder, and a
/// package's.
pub fn verify(path: &str, files: &dyn Files) -> Result<(lineage::FileId, String), String> {
    let real = files.real_path(path).ok_or_else(|| format!("{path} cannot be read"))?;
    if real != path {
        return Err(format!("{path} is not its own real path, which the kernel names at an exec: name {real}"));
    }
    if !files.program(path) {
        return Err(format!("{path} is not a program, a regular file with an execute bit"));
    }
    if files.script(path) {
        return Err(format!(
            "{path} is a script, which runs as its interpreter, the program the kernel names at its exec; name a program, never a script's interpreter"
        ));
    }
    if !files.roots_alone(path) {
        return Err(format!("{path} is not root's alone down every folder, so an account could change it, or put another file at its path"));
    }
    if files.privileged(path) {
        return Err(format!(
            "{path} is set-user-ID or set-group-ID, or has file capabilities, so what it is given runs with another account's power or more than the account's"
        ));
    }
    let package = files.package(path).ok_or_else(|| format!("{path} is in no package's list of files, so no package vouches for it"))?;
    // A package's section, `AREA/SECTION` as Ubuntu's are, by the section.
    let section = files.section(package.split(':').next().unwrap_or(&package));
    if let Some(s) = section.as_deref().map(|s| s.rsplit('/').next().unwrap_or(s))
        && REFUSED_SECTIONS.contains(&s)
    {
        return Err(format!("{path} is of the package {package}, whose section, {s}, holds programs that run code they are given"));
    }
    let file = files.ident(path).ok_or_else(|| format!("{path} cannot be read by its device and inode"))?;
    Ok((file, package))
}

/// The handlers the configuration names, as lineage marks by them: each
/// image by its path and the file `checked` found there
/// ([`lineage::Matcher::Packaged`]), every handler chaining
/// ([`lineage::Handler::chains`]); the files, by path, for lineage on Linux
/// to read again after an upgrade (`procs::Procs::use_packaged`); and what
/// was left out and why, each a line to say loudly.
pub struct Built {
    pub handlers: Vec<(String, lineage::Handler)>,
    pub files: std::collections::HashMap<String, Option<lineage::FileId>>,
    pub said: Vec<String>,
}

/// What the start says, loudly, where no handler could be named at all.
pub const NO_HANDLER: &str = "CONTENT HANDLERS' CHILDREN ARE NOT SESSIONS: --content-sessions is on, but no handler's own image could be named, so \
     nothing marks and what a browser or a viewer starts is in no session";

/// [`Built`] from the lines `images`, each path checked once by `checked`
/// ([`verify`]). A handler whose lines are a mediator's mediates and does
/// not chain; any other chains. An image whose file fails is kept
/// unconfirmed: it marks by its path alone, so what its handler starts is
/// a content root, and no file is its own until the path names one that
/// passes; each is said, and a handler with no confirmed image of its own said
/// loudly.
pub fn build(images: &[Image], checked: &dyn Fn(&str) -> Result<lineage::FileId, String>) -> Built {
    let mut found: std::collections::HashMap<String, Result<lineage::FileId, String>> = std::collections::HashMap::new();
    for i in images {
        found.entry(i.path.clone()).or_insert_with(|| checked(&i.path));
    }
    let mut built = Built { handlers: Vec::new(), files: std::collections::HashMap::new(), said: Vec::new() };
    for i in images {
        let at = match built.handlers.iter().position(|(n, _)| *n == i.name) {
            Some(at) => at,
            None => {
                let mediates = images.iter().any(|j| j.name == i.name && j.role == Role::Mediator);
                let h = lineage::Handler { kind: model::AgentKind::Content, own: Vec::new(), children: Vec::new(), judged: Vec::new(), chains: !mediates, mediates };
                built.handlers.push((i.name.clone(), h));
                built.handlers.len() - 1
            }
        };
        let file = match &found[&i.path] {
            Ok(file) => Some(*file),
            Err(e) => {
                built.said.push(format!(
                    "content: --handler {} is not confirmed: {e}; its path alone marks, so what its handler starts is a content session's, and no file there is its own until the path names one that passes",
                    i.line()
                ));
                None
            }
        };
        let m = lineage::Matcher::Packaged { path: i.path.clone(), file };
        let h = &mut built.handlers[at].1;
        if i.own() { h.own.push(m) } else { h.children.push(m) }
        built.files.insert(i.path.clone(), file);
    }
    for (name, h) in &built.handlers {
        if !h.own.iter().any(|m| matches!(m, lineage::Matcher::Packaged { file: Some(_), .. })) {
            built.said.push(format!(
                "CONTENT HANDLER {name} HAS NO CONFIRMED IMAGE: it is marked by its path alone, so what it starts, its own helpers among them, is a content session's"
            ));
        }
    }
    if built.handlers.is_empty() {
        built.said.push(NO_HANDLER.to_owned());
    }
    built
}

/// What the start line, `guard status` and `guard coverage` say where the
/// stream program does not run, so a content session's connections to the
/// sockets as good as root are not refused.
pub const ROOT_SOCKETS_NOT_REFUSED: &str = "THE SOCKETS AS GOOD AS ROOT ARE NOT REFUSED to a content session";

/// The start's line on the content kind, with its switch on: the handlers
/// lineage marks by, by name, what a session of the kind is refused,
/// whether the stream program refuses the sockets as good as root as it
/// runs, and what told keeps refused. None with the switch off.
pub fn start_line(c: &crate::config::Config, named: &[String], stream: bool) -> Option<String> {
    if !c.content.on() {
        return None;
    }
    let handlers = if named.is_empty() { "no handler is marked by".to_owned() } else { format!("handlers {} are marked by", named.join(", ")) };
    let root = if stream { "the sockets as good as root are refused".to_owned() } else { format!("{ROOT_SOCKETS_NOT_REFUSED}, since Guard's BPF programs do not run") };
    let setting = match c.content {
        policy::footholds::Setting::Told => "told: a refusal there is let through and told, but R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's",
        _ => "refused: every rule refuses there as in any session",
    };
    Some(format!(
        "footholds=content:{}: what a content handler starts that is neither its own code, a child on its list, nor another handler's own image is a session \
         of its own, and so is any of those set going with a variable that loads code its handler was not started with, or below a mediator; {handlers} their packaged files, each its path's file by device and inode; in such a session what \
         scripts read (R-022) and an agent's start (R-012) are refused, {root}, and every block is told to the developer; {setting}",
        c.content.name()
    ))
}

/// The real file system, for the daemon and `--check-handler`: the
/// packages that own the paths asked about are read in one pass over
/// dpkg's lists of files, for every path given when it is made and the one
/// asked, each path once and the pass stopped once each is found; a path
/// none names is remembered, so no path costs a second pass. dpkg's status is
/// read once for the sections.
pub struct Real {
    paths: Vec<String>,
    packages: std::cell::RefCell<std::collections::HashMap<String, Option<String>>>,
    sections: std::cell::OnceCell<std::collections::HashMap<String, String>>,
}

impl Real {
    /// For the images at `paths`, whose packages one pass reads.
    pub fn for_paths(paths: &[String]) -> Real {
        Real { paths: paths.to_vec(), packages: std::cell::RefCell::new(std::collections::HashMap::new()), sections: std::cell::OnceCell::new() }
    }
}

/// Each package's section in dpkg's status, `text`, by its name; the
/// first stanza of a name wins.
pub fn sections_of(text: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for stanza in text.split("\n\n") {
        let field = |name: &str| stanza.lines().find_map(|l| l.strip_prefix(name)).map(|v| v.trim().to_owned());
        if let (Some(package), Some(section)) = (field("Package:"), field("Section:")) {
            out.entry(package).or_insert(section);
        }
    }
    out
}

/// The package whose list of files in dpkg's own folder, `info`, names each
/// of `paths` by any of its paths under the merged `/usr`
/// (`listing::package_paths`), by the list's name; each path once, the
/// lists read until every one is found.
pub fn packages_of(info: &std::path::Path, paths: &[String]) -> std::collections::HashMap<String, String> {
    let distinct: std::collections::BTreeSet<&String> = paths.iter().collect();
    let mut wanted = std::collections::BTreeMap::new();
    for p in &distinct {
        for alias in crate::listing::package_paths(p) {
            wanted.insert(alias, (*p).clone());
        }
    }
    let mut found = std::collections::HashMap::new();
    let Ok(dir) = std::fs::read_dir(info) else { return found };
    for e in dir.flatten() {
        if found.len() == distinct.len() {
            break;
        }
        let path = e.path();
        if path.extension().is_none_or(|x| x != "list") {
            continue;
        }
        let Some(package) = path.file_stem().and_then(|s| s.to_str()) else { continue };
        if let Ok(text) = std::fs::read_to_string(&path) {
            for p in crate::listing::listed_in(&text, &wanted) {
                found.entry(p.to_owned()).or_insert_with(|| package.to_owned());
            }
        }
    }
    found
}

impl Files for Real {
    fn real_path(&self, path: &str) -> Option<String> {
        std::fs::canonicalize(path).ok()?.into_os_string().into_string().ok()
    }
    fn program(&self, path: &str) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    fn script(&self, path: &str) -> bool {
        use std::io::Read;
        let mut head = [0u8; 2];
        std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && &head == b"#!"
    }
    fn roots_alone(&self, path: &str) -> bool {
        crate::procfs::roots_alone_down(std::path::Path::new(path))
    }
    fn package(&self, path: &str) -> Option<String> {
        if let Some(known) = self.packages.borrow().get(path) {
            return known.clone();
        }
        let mut asked: Vec<String> = self.paths.iter().filter(|p| !self.packages.borrow().contains_key(*p)).cloned().collect();
        asked.push(path.to_owned());
        let mut found = packages_of(std::path::Path::new("/var/lib/dpkg/info"), &asked);
        let mut known = self.packages.borrow_mut();
        for p in asked {
            let package = found.remove(&p);
            known.entry(p).or_insert(package);
        }
        known.get(path).cloned().flatten()
    }
    fn privileged(&self, path: &str) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let Ok(m) = std::fs::metadata(path) else { return true };
        m.permissions().mode() & 0o6000 != 0 || capabilities(path)
    }
    fn section(&self, package: &str) -> Option<String> {
        self.sections.get_or_init(|| sections_of(&std::fs::read_to_string("/var/lib/dpkg/status").unwrap_or_default())).get(package).cloned()
    }
    #[cfg(target_os = "linux")]
    fn ident(&self, path: &str) -> Option<lineage::FileId> {
        let found = crate::outside::ident::exe_of(path)?;
        Some((u64::from(found.dev), found.ino))
    }
    #[cfg(not(target_os = "linux"))]
    fn ident(&self, _path: &str) -> Option<lineage::FileId> {
        None
    }
}

/// Whether the file at `path` has file capabilities, its
/// `security.capability` attribute (`capabilities(7)`), or whether that
/// cannot be told: an attribute the file system cannot hold, or none set,
/// is none.
#[cfg(target_os = "linux")]
fn capabilities(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else { return true };
    // SAFETY: asks the size of one named attribute of a file named by a
    // nul-terminated path, into no buffer.
    let n = unsafe { libc::getxattr(c.as_ptr(), c"security.capability".as_ptr(), std::ptr::null_mut(), 0) };
    if n >= 0 {
        return true;
    }
    !matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ENODATA) | Some(libc::EOPNOTSUPP))
}

#[cfg(not(target_os = "linux"))]
fn capabilities(_path: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// dpkg's status read for each package's section, the first stanza of
    /// a name winning, and a stanza with no section none.
    #[test]
    fn a_packages_section_is_read_from_dpkgs_status() {
        let status = "Package: coreutils\nStatus: install ok installed\nSection: utils\n\nPackage: patch\nSection: vcs\n\nPackage: patch\nSection: other\n\nPackage: bare\nVersion: 1\n";
        let s = sections_of(status);
        assert_eq!(s.get("coreutils").map(String::as_str), Some("utils"));
        assert_eq!(s.get("patch").map(String::as_str), Some("vcs"));
        assert_eq!(s.get("bare"), None);
    }

    /// A stand-in file system: each path's real path, whether it is a
    /// program, a script, root's alone, its package and its file.
    #[derive(Default)]
    struct Fake {
        real: HashMap<String, String>,
        scripts: Vec<String>,
        writable: Vec<String>,
        unpackaged: Vec<String>,
        missing: Vec<String>,
        privileged: Vec<String>,
        sections: HashMap<String, String>,
    }

    impl Files for Fake {
        fn real_path(&self, path: &str) -> Option<String> {
            if self.missing.iter().any(|m| m == path) {
                return None;
            }
            Some(self.real.get(path).cloned().unwrap_or_else(|| path.to_owned()))
        }
        fn program(&self, path: &str) -> bool {
            !self.missing.iter().any(|m| m == path)
        }
        fn script(&self, path: &str) -> bool {
            self.scripts.iter().any(|s| s == path)
        }
        fn roots_alone(&self, path: &str) -> bool {
            !self.writable.iter().any(|w| w == path)
        }
        fn package(&self, path: &str) -> Option<String> {
            (!self.unpackaged.iter().any(|u| u == path)).then(|| path.rsplit('/').next().unwrap_or("coreutils").to_owned())
        }
        fn ident(&self, path: &str) -> Option<lineage::FileId> {
            (!self.missing.iter().any(|m| m == path)).then_some((8, path.len() as u64))
        }
        fn privileged(&self, path: &str) -> bool {
            self.privileged.iter().any(|p| p == path)
        }
        fn section(&self, package: &str) -> Option<String> {
            Some(self.sections.get(package).cloned().unwrap_or_else(|| "utils".to_owned()))
        }
    }

    /// A corpus of 58 paths. The 50 shells, interpreters, emulators, loaders,
    /// general tools and deputies are refused as an image of a handler's own, a
    /// child on its list and a mediator's; the check's stand-ins and the
    /// wrappers that run what they are given as a root are taken.
    #[test]
    fn the_hostile_corpus_is_refused_but_for_the_stand_ins() {
        let refused = [
            "/usr/bin/gjs-console", "/usr/bin/mksh", "/usr/bin/yash", "/usr/bin/posh", "/usr/bin/rc", "/usr/bin/pypy3", "/usr/lib/R/bin/exec/R",
            "/usr/bin/octave-cli", "/usr/bin/emacs-gtk", "/usr/bin/emacs-nox", "/usr/bin/gdb", "/usr/bin/gs", "/usr/bin/ghostscript", "/usr/bin/qemu-x86_64",
            "/usr/bin/qemu-aarch64-static", "/usr/lib/x86_64-linux-musl/libc.so", "/usr/lib/x86_64-linux-gnu/ld-2.31.so", "/usr/bin/sqlite3",
            "/usr/bin/perl5.38.2", "/usr/bin/tclsh8.6", "/usr/bin/ruby3.2", "/usr/bin/gio", "/usr/bin/find", "/usr/bin/ffmpeg", "/usr/bin/gst-launch-1.0",
            "/usr/bin/convert-im6.q16", "/usr/bin/ssh", "/usr/bin/ssh-keygen", "/usr/bin/rm", "/usr/bin/ln", "/usr/bin/chmod", "/usr/bin/truncate",
            "/usr/bin/lp", "/usr/bin/xclip", "/usr/bin/systemd-run", "/usr/bin/systemctl", "/usr/bin/gdbus", "/usr/bin/busctl", "/usr/bin/dbus-send",
            "/usr/bin/gtk-launch", "/usr/bin/tmux", "/usr/bin/screen", "/usr/bin/snap", "/usr/bin/flatpak", "/usr/bin/pkexec", "/usr/bin/sudo",
            "/usr/bin/crontab", "/usr/bin/at", "/usr/bin/dconf", "/usr/bin/gsettings",
        ];
        assert_eq!(refused.len(), 50);
        for p in refused {
            assert!(refused_program(p).is_some(), "{p}");
            for role in ["own", "child", "mediator"] {
                assert!(parse_handler(&format!("h={role}:{p}")).is_err(), "{role} {p}");
            }
        }
        for p in ["/usr/bin/flock", "/usr/bin/taskset", "/usr/bin/chrt", "/usr/bin/ionice", "/usr/bin/env", "/usr/bin/xargs", "/usr/bin/cksum", "/usr/bin/b2sum"] {
            assert_eq!(refused_program(p), None, "{p}");
        }
        // A mediator's binaries, the portal's and Flatpak's session helper's,
        // are no program refused by name.
        for p in ["/usr/libexec/xdg-desktop-portal", "/usr/libexec/flatpak-session-helper"] {
            assert_eq!(refused_program(p), None, "{p}");
        }
    }

    /// Beyond names, a file that is set-user-ID, set-group-ID or has
    /// capabilities is refused, which would run as another account or with
    /// privilege; and so is a program whose package's section holds programs
    /// that run code they are given. The check says whether the line itself is
    /// refused, so the daemon would not start with it, or its file, which the
    /// daemon leaves unconfirmed.
    #[test]
    fn a_privileged_file_and_a_code_runners_package_are_refused() {
        let fake = Fake {
            privileged: vec!["/usr/bin/passwd".into()],
            sections: HashMap::from([("patch".to_owned(), "vcs".to_owned()), ("viewer".to_owned(), "universe/gnome".to_owned()), ("gcc-13".to_owned(), "universe/devel".to_owned())]),
            ..Fake::default()
        };
        assert!(verify("/usr/bin/passwd", &fake).unwrap_err().contains("set-user-ID"));
        assert!(verify("/usr/bin/patch", &fake).unwrap_err().contains("vcs"));
        assert!(verify("/usr/bin/gcc-13", &fake).unwrap_err().contains("devel"), "a section's area taken off");
        assert!(verify("/usr/bin/viewer", &fake).is_ok());
        assert!(matches!(check_handler("x=own:/usr/bin/bash", &fake), Err(Refused::Line(_))), "the line: the daemon would not start with it");
        assert!(matches!(check_handler("x=own:/usr/bin/passwd", &fake), Err(Refused::File(_))), "the file: the daemon leaves it unconfirmed");
        assert!(check_handler("x=mediator:/usr/bin/viewer", &fake).is_ok());
    }

    /// `policy::grant`'s uploaders, the container and virtual machine tools,
    /// deputies to the desktop's services and the developer's own programs, the
    /// keystroke tools, mail and web clients and other programs that read,
    /// write or send any file, and programs that run code they are given in
    /// their own process, refused in every role; and the editors', TeX's and
    /// Mono's sections. A media viewer, which handles untrusted content by its
    /// nature, and the stand-ins are taken.
    #[test]
    fn the_second_hostile_corpus_is_refused_but_for_the_viewers() {
        let refused = [
            "/usr/bin/docker", "/usr/bin/kubectl", "/usr/bin/gh", "/usr/bin/aws", "/usr/bin/gcloud", "/usr/bin/rclone", "/usr/bin/podman", "/usr/bin/virsh",
            "/usr/bin/lxc", "/usr/bin/incus", "/usr/bin/gapplication", "/usr/bin/dbus-update-activation-environment", "/usr/bin/gnome-terminal",
            "/usr/bin/nautilus", "/usr/bin/loginctl", "/usr/bin/systemd-mount", "/usr/bin/systemd-tmpfiles", "/usr/bin/pactl", "/usr/bin/xdotool",
            "/usr/bin/ydotool", "/usr/bin/wtype", "/usr/bin/mutt", "/usr/bin/neomutt", "/usr/bin/s-nail", "/usr/bin/msmtp", "/usr/bin/lynx", "/usr/bin/w3m",
            "/usr/bin/xsltproc", "/usr/bin/xmllint", "/usr/bin/secret-tool", "/usr/bin/keyctl", "/usr/bin/mc", "/usr/bin/pandoc", "/usr/bin/blender",
            "/usr/bin/luatex", "/usr/bin/mono", "/usr/bin/strace", "/usr/bin/perf", "/usr/bin/bpftrace",
        ];
        for p in refused {
            assert!(refused_program(p).is_some(), "{p}");
            for role in ["own", "child", "mediator"] {
                assert!(parse_handler(&format!("h={role}:{p}")).is_err(), "{role} {p}");
            }
        }
        for p in ["/usr/bin/mpv", "/usr/bin/vlc", "/usr/bin/evince", "/usr/bin/stdbuf", "/usr/bin/flock", "/usr/bin/ionice", "/usr/bin/b2sum"] {
            assert_eq!(refused_program(p), None, "{p}");
        }
        let fake = Fake {
            sections: HashMap::from([("gedit".to_owned(), "universe/editors".to_owned()), ("texlive-binaries".to_owned(), "tex".to_owned()), ("mono-runtime".to_owned(), "cli-mono".to_owned())]),
            ..Fake::default()
        };
        for (p, s) in [("/usr/bin/gedit", "editors"), ("/usr/bin/texlive-binaries", "tex"), ("/usr/bin/mono-runtime", "cli-mono")] {
            assert!(verify(p, &fake).is_err_and(|e| e.contains(s)), "{p}");
        }
    }

    /// The form: a name and its role, a path that is absolute and plain.
    #[test]
    fn a_handler_line_is_a_name_a_role_and_a_plain_absolute_path() {
        assert_eq!(
            parse_handler("browser=own:/usr/bin/timeout"),
            Ok(Image { name: "browser".into(), role: Role::Own, path: "/usr/bin/timeout".into() })
        );
        assert_eq!(
            parse_handler("mail.client_2-x=child:/usr/lib/x86_64-linux-gnu/helper"),
            Ok(Image { name: "mail.client_2-x".into(), role: Role::Child, path: "/usr/lib/x86_64-linux-gnu/helper".into() })
        );
        assert_eq!(parse_handler("browser=own:/usr/bin/timeout").unwrap().line(), "browser=own:/usr/bin/timeout");
        let long_name = format!("{}=own:/usr/bin/timeout", "n".repeat(65));
        let long_path = format!("b=own:/{}", "p".repeat(4096));
        for bad in [
            "",
            "browser",
            "=own:/usr/bin/timeout",
            "bro wser=own:/usr/bin/timeout",
            "browser=mine:/usr/bin/timeout",
            "browser=own:usr/bin/timeout",
            "browser=own:/usr/bin/",
            "browser=own:/usr/bin//timeout",
            "browser=own:/usr/bin/./timeout",
            "browser=own:/usr/../usr/bin/timeout",
            "browser=own:/usr/bin/time*",
            "browser=own:/usr/bin/time out",
            "browser=own:/usr/bin/time\tout",
            "browser=own:/usr/bin/time\u{1}out",
            "browser=own:/usr/bin/time%Uout",
            "browser=own:/usr/bin/$HOME",
            "browser=own:/usr/bin/time\\out",
            "browser=own:/usr/bin/time\"out",
            "browser=own:/usr/bin/time;out",
            "browser=own:/usr/bin/a=b",
            "browser=own:/usr/bin/a:b",
            "browser=own:platform:com.apple.Preview",
            &long_name,
            &long_path,
        ] {
            assert!(parse_handler(bad).is_err(), "{bad:?}");
        }
    }

    /// Never a shell, an interpreter, a general tool, the system's loader
    /// or a multi-call program, as an image of its own or a child.
    #[test]
    fn a_shell_an_interpreter_a_general_tool_or_a_loader_is_refused() {
        for path in [
            "/usr/bin/bash",
            "/usr/bin/dash",
            "/usr/bin/python3.12",
            "/usr/bin/perl",
            "/usr/bin/node",
            "/usr/bin/cat",
            "/usr/bin/curl",
            "/usr/bin/cp",
            "/usr/bin/vim.basic",
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/usr/lib64/ld64.so.2",
            "/usr/bin/busybox",
            "/usr/bin/perl5.38-x86_64-linux-gnu",
            "/usr/bin/emacs-gtk",
            "/usr/bin/python3.12-dbg",
            "/usr/bin/rbash",
            "/usr/bin/mksh",
            "/usr/bin/yash",
            "/usr/bin/gjs",
            "/usr/bin/gjs-console",
            "/usr/bin/R",
            "/usr/bin/gdb",
            "/usr/bin/m4",
        ] {
            assert!(refused_program(path).is_some(), "{path}");
            for role in ["own", "child"] {
                let e = parse_handler(&format!("x={role}:{path}")).expect_err(path);
                assert!(e.contains("shell, an interpreter, a general tool"), "{e}");
            }
        }
        for path in ["/usr/bin/timeout", "/usr/bin/nice", "/usr/bin/setsid", "/usr/bin/sha256sum", "/usr/bin/evince", "/usr/lib/thunderbird/thunderbird"] {
            assert_eq!(refused_program(path), None, "{path}");
        }
    }

    /// The file named must be its own real path, a program and no script,
    /// root's alone down every folder, and a package's; a file the account
    /// can write is refused.
    #[test]
    fn a_handlers_file_is_a_packaged_program_of_roots_alone_at_its_real_path() {
        let fake = Fake {
            real: HashMap::from([("/bin/timeout".to_owned(), "/usr/bin/timeout".to_owned())]),
            scripts: vec!["/usr/bin/xdg-open".into()],
            writable: vec!["/home/dev/bin/viewer".into(), "/opt/vendor/app".into()],
            unpackaged: vec!["/usr/local/bin/viewer".into(), "/home/dev/bin/viewer".into()],
            missing: vec!["/usr/bin/gone".into()],
            ..Fake::default()
        };
        let (file, package) = verify("/usr/bin/timeout", &fake).expect("a packaged program");
        assert_eq!((file, package.as_str()), ((8, 16), "timeout"));
        let why = |p| verify(p, &fake).expect_err(p);
        assert!(why("/bin/timeout").contains("/usr/bin/timeout"), "named by its real path");
        assert!(why("/usr/bin/xdg-open").contains("script"));
        assert!(why("/home/dev/bin/viewer").contains("root's alone"), "a file the account can write");
        assert!(why("/opt/vendor/app").contains("root's alone"));
        assert!(why("/usr/local/bin/viewer").contains("no package"));
        assert!(why("/usr/bin/gone").contains("cannot be read"));
        // --check-handler: the form, the program, then the file.
        let ok = check_handler("browser=own:/usr/bin/timeout", &fake).expect("taken");
        assert!(ok.contains("browser=own:/usr/bin/timeout") && ok.contains("package timeout"), "{ok}");
        assert!(check_handler("browser=own:/usr/bin/bash", &fake).unwrap_err().words().contains("shell, an interpreter"));
        assert!(check_handler("browser=own:/home/dev/bin/viewer", &fake).unwrap_err().words().contains("root's alone"));
        assert!(check_handler("browser=own:bin/x", &fake).is_err());
    }

    /// The handlers as lineage takes them: each image by its path and the
    /// file found there, grouped by name in the order given; a handler
    /// chains and a mediator does not, its lines its own images; an image
    /// whose file fails its check kept unconfirmed, marking by its path
    /// alone, and said, and a handler none of whose own images is confirmed
    /// said loudly.
    #[test]
    fn the_handlers_are_built_from_the_images_whose_files_are_checked() {
        let line = |s: &str| parse_handler(s).unwrap();
        let images = [
            line("browser=own:/usr/bin/timeout"),
            line("browser=own:/usr/bin/sha256sum"),
            line("browser=child:/usr/bin/nice"),
            line("viewer=own:/usr/local/bin/viewer"),
            line("viewer=child:/usr/bin/nice"),
            line("mediator=mediator:/usr/bin/setsid"),
        ];
        let checks = std::cell::RefCell::new(Vec::new());
        let checked = |p: &str| {
            checks.borrow_mut().push(p.to_owned());
            match p {
                "/usr/local/bin/viewer" => Err("/usr/local/bin/viewer is in no package's list of files".to_owned()),
                _ => Ok((8, p.len() as u64)),
            }
        };
        let built = build(&images, &checked);
        assert_eq!(checks.borrow().iter().filter(|p| *p == "/usr/bin/nice").count(), 1, "each path checked once");
        let names: Vec<&str> = built.handlers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["browser", "viewer", "mediator"], "a handler with no confirmed image is kept, marking by its path");
        let browser = &built.handlers[0].1;
        assert_eq!(
            browser.own,
            [
                lineage::Matcher::Packaged { path: "/usr/bin/timeout".into(), file: Some((8, 16)) },
                lineage::Matcher::Packaged { path: "/usr/bin/sha256sum".into(), file: Some((8, 18)) }
            ]
        );
        assert_eq!(browser.children, [lineage::Matcher::Packaged { path: "/usr/bin/nice".into(), file: Some((8, 13)) }]);
        assert!(browser.chains && !browser.mediates && browser.judged.is_empty() && browser.kind == model::AgentKind::Content);
        let viewer = &built.handlers[1].1;
        assert_eq!(viewer.own, [lineage::Matcher::Packaged { path: "/usr/local/bin/viewer".into(), file: None }], "unconfirmed, by its path");
        let mediator = &built.handlers[2].1;
        assert!(mediator.mediates && !mediator.chains && mediator.children.is_empty());
        assert_eq!(mediator.own, [lineage::Matcher::Packaged { path: "/usr/bin/setsid".into(), file: Some((8, 15)) }]);
        assert!(built.said.iter().any(|s| s.contains("viewer=own:/usr/local/bin/viewer is not confirmed") && s.contains("no package")), "{:?}", built.said);
        assert!(built.said.iter().any(|s| s.starts_with("CONTENT HANDLER viewer HAS NO CONFIRMED IMAGE")), "{:?}", built.said);
        assert_eq!(built.files.len(), 5, "every image's path, an unconfirmed one's among them: {:?}", built.files);
        assert_eq!(built.files.get("/usr/local/bin/viewer"), Some(&None));
    }

    /// The start's line, with the switch on alone: the handlers by name,
    /// what a content session is refused, the sockets as good as root as
    /// the stream program runs, and what told keeps refused.
    #[test]
    fn the_start_says_the_content_switch_and_its_handlers() {
        let c = |args: &[&str]| match crate::config::parse_args(args.iter().map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("{other:?}"),
        };
        assert_eq!(start_line(&c(&["--enforce", "--default-roots"]), &[], true), None);
        let told = c(&["--enforce", "--default-roots", "--content-sessions", "told", "--handler", "browser=own:/usr/bin/timeout"]);
        let line = start_line(&told, &["browser".to_owned(), "mediator".to_owned()], true).unwrap();
        assert!(line.starts_with("footholds=content:told: "), "{line}");
        assert!(line.contains("handlers browser, mediator") && line.contains("R-022") && line.contains("R-012") && line.contains("the sockets as good as root are refused"), "{line}");
        assert!(line.contains("R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's"), "{line}");
        assert!(line.contains("a variable that loads code its handler was not started with, or below a mediator"), "the exceptions' limits: {line}");
        let bare = start_line(&told, &[], false).unwrap();
        assert!(bare.contains(ROOT_SOCKETS_NOT_REFUSED) && bare.contains("no handler"), "{bare}");
        let refused = c(&["--enforce", "--default-roots", "--content-sessions", "refused", "--handler", "browser=own:/usr/bin/timeout"]);
        assert!(start_line(&refused, &["browser".to_owned()], true).unwrap().contains("refused: every rule refuses there as in any session"));
        assert!(!line.contains('\u{2014}') && !line.contains('\u{2013}'));
    }

    /// The package that owns a path, by dpkg's lists of files: by either
    /// of its paths under the merged `/usr`, the list's name the package's,
    /// a path no list names in none, and only the lists' own files read.
    #[test]
    fn a_package_owns_a_path_its_list_of_files_names() {
        let dir = std::env::temp_dir().join(format!("guard-content-dpkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("coreutils.list"), "/.\n/usr\n/usr/bin\n/usr/bin/timeout\n/usr/bin/nice\n").unwrap();
        std::fs::write(dir.join("util-linux.list"), "/.\n/bin/setsid\n").unwrap();
        std::fs::write(dir.join("decoy.md5sums"), "x  /usr/bin/elsewhere\n").unwrap();
        let paths: Vec<String> = ["/usr/bin/timeout", "/usr/bin/setsid", "/usr/bin/elsewhere", "/usr/bin/nice"].iter().map(|s| (*s).to_owned()).collect();
        let found = packages_of(&dir, &paths);
        assert_eq!(found.get("/usr/bin/timeout").map(String::as_str), Some("coreutils"));
        assert_eq!(found.get("/usr/bin/nice").map(String::as_str), Some("coreutils"));
        assert_eq!(found.get("/usr/bin/setsid").map(String::as_str), Some("util-linux"), "by its path before the merge");
        assert_eq!(found.get("/usr/bin/elsewhere"), None, "only lists of files are read");
        assert!(packages_of(&dir.join("none"), &paths).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The coverage rows the content kind stands on, each a scenario of
    /// stand-in programs through the handlers `build` makes and lineage's
    /// tracker, nothing started: a handler's own process is marked and in no
    /// session, what it starts that is on its list is in none and keeps the
    /// mark, one handler's start of another's image hands the mark over and
    /// starts no session, and any other program started below a mark is the
    /// root of a session of the content kind.
    mod rows {
        use super::*;
        use lineage::{Exec, Tracker};
        use model::{AgentKind, AgentTag, Notified, ProcessToken, Verdict};
        use policy::footholds::{Setting, Switches};

        /// Not any handler's, listed nowhere.
        const PAYLOAD: &str = "/opt/stand-in/payload";

        /// A row: the coverage ids it stands for, the `--handler` lines, the
        /// image of the handler that starts first, the image of a second
        /// handler it starts, if the row is a chain, and a program on the
        /// list of the handler that holds the mark at the end.
        struct Row {
            ids: &'static [&'static str],
            lines: &'static [&'static str],
            first: &'static str,
            then: Option<&'static str>,
            listed: &'static str,
        }

        const ROWS: &[Row] = &[
            Row { ids: &["T1189"], lines: &["browser=own:/usr/bin/timeout", "browser=child:/usr/bin/nice"], first: "/usr/bin/timeout", then: None, listed: "/usr/bin/nice" },
            Row { ids: &["T1203"], lines: &["viewer=own:/usr/bin/md5sum", "viewer=child:/usr/bin/nice"], first: "/usr/bin/md5sum", then: None, listed: "/usr/bin/nice" },
            Row {
                ids: &["T1566", "T1566.001"],
                lines: &["mail=own:/usr/bin/timeout", "mail=child:/usr/bin/nice", "viewer=own:/usr/bin/md5sum", "viewer=child:/usr/bin/cksum"],
                first: "/usr/bin/timeout",
                then: Some("/usr/bin/md5sum"),
                listed: "/usr/bin/cksum",
            },
            Row {
                ids: &["T1566", "T1566.002"],
                lines: &["mail=own:/usr/bin/timeout", "mail=child:/usr/bin/nice", "browser=own:/usr/bin/sha256sum", "browser=child:/usr/bin/cksum"],
                first: "/usr/bin/timeout",
                then: Some("/usr/bin/sha256sum"),
                listed: "/usr/bin/cksum",
            },
            Row {
                ids: &["T1566", "T1566.003"],
                lines: &["chat=own:/usr/bin/b2sum", "chat=child:/usr/bin/nice", "browser=own:/usr/bin/sha256sum", "browser=child:/usr/bin/cksum"],
                first: "/usr/bin/b2sum",
                then: Some("/usr/bin/sha256sum"),
                listed: "/usr/bin/cksum",
            },
        ];

        fn systemd() -> ProcessToken {
            ProcessToken::for_test(1, 7)
        }

        fn token(pid: u32) -> ProcessToken {
            ProcessToken::for_test(pid, 2)
        }

        fn tracker(lines: &[&str]) -> Tracker {
            let images: Vec<Image> = lines.iter().map(|l| parse_handler(l).unwrap()).collect();
            let built = build(&images, &|p: &str| Ok((8, p.len() as u64)));
            let mut tr = Tracker::with_handlers(Vec::new(), built.handlers.into_iter().map(|(_, h)| h).collect());
            tr.seed(&[]);
            tr
        }

        /// Process `pid`, forked from `parent`, runs `path`, whose file the
        /// platform read or did not: the session the exec puts it in, if any,
        /// and the mark it carries, if any.
        fn start(tr: &mut Tracker, pid: u32, parent: ProcessToken, path: &'static str, read: bool) -> (Option<AgentTag>, Option<AgentKind>) {
            let fork = ProcessToken::for_test(pid, 1);
            tr.on_fork(fork, parent);
            let exec = Exec {
                token: token(pid),
                prior_token: Some(fork),
                parent_token: Some(parent),
                path,
                signing_id: None,
                team_id: None,
                npm_lifecycle_event: None,
                build_env: None,
                script: None,
                real_script: None,
                dyld_env: false,
                platform: false,
                file: read.then_some((8, path.len() as u64)),
            };
            let session = tr.on_exec(&exec);
            (session, tr.marked(token(pid).key))
        }

        /// What a row's walk finds, in the order it is made: the first
        /// handler's own process, the second's if it is a chain, a program on
        /// the list of the one that holds the mark, a program on no list, the
        /// first handler's list's program below a chain's second, and a
        /// process the developer started, with what it starts.
        struct Found {
            own: (Option<AgentTag>, Option<AgentKind>),
            handed: Option<(Option<AgentTag>, Option<AgentKind>)>,
            listed: (Option<AgentTag>, Option<AgentKind>),
            payload: (Option<AgentTag>, Option<AgentKind>),
            below: Option<AgentTag>,
            forgotten: Option<(Option<AgentTag>, Option<AgentKind>)>,
            helper: (Option<AgentTag>, Option<AgentKind>),
            developer: (Option<AgentTag>, Option<AgentKind>),
            developers_child: (Option<AgentTag>, Option<AgentKind>),
        }

        fn walk(tr: &mut Tracker, row: &Row) -> Found {
            let own = start(tr, 100, systemd(), row.first, false);
            let (holder, handed) = match row.then {
                Some(next) => (101, Some(start(tr, 101, token(100), next, true))),
                None => (100, None),
            };
            let listed = start(tr, 102, token(holder), row.listed, true);
            let payload = start(tr, 103, token(holder), PAYLOAD, true);
            let below = tr.on_fork(ProcessToken::for_test(104, 1), token(103));
            let forgotten = row.then.map(|_| start(tr, 105, token(holder), "/usr/bin/nice", true));
            let helper = start(tr, 108, token(holder), row.then.unwrap_or(row.first), true);
            let developer = start(tr, 106, systemd(), "/usr/bin/git", true);
            let developers_child = start(tr, 107, token(106), PAYLOAD, true);
            Found { own, handed, listed, payload, below, forgotten, helper, developer, developers_child }
        }

        /// Each row, by the ids of the coverage map it stands for: with its
        /// handlers named, the handler's own process is marked and in no
        /// session, a program on its list is in none and keeps the mark, a
        /// chain keeps the second handler's mark and starts no session, and
        /// a program on no list is a content session's root whose children
        /// are in that session. A process of the developer's, and what it
        /// starts, are in none and unmarked.
        #[test]
        fn each_content_row_is_a_handlers_unlisted_child_a_session_and_its_own_work_none() {
            let marked = || (None, Some(AgentKind::Content));
            for row in ROWS {
                let what = row.ids.join(" ");
                let mut tr = tracker(row.lines);
                let f = walk(&mut tr, row);
                assert_eq!(f.own, marked(), "{what}: the handler's own process, marked and in no session");
                assert_eq!(f.handed, row.then.map(|_| marked()), "{what}: a handler's start of another's image, the chain's mark and no session");
                assert_eq!(f.listed, marked(), "{what}: a program on the list, in no session and marked");
                assert_eq!(f.helper, marked(), "{what}: the holder's own image again, its helper, in no session and marked");
                let (session, mark) = f.payload;
                let session = session.unwrap_or_else(|| panic!("{what}: a program on no list is a session"));
                assert_eq!((session.kind, session.root_token, mark), (AgentKind::Content, token(103), None), "{what}");
                assert_eq!(session.session, "103.2", "{what}");
                assert_eq!(f.below, Some(session), "{what}: what the program starts is in its session");
                if let Some((forgotten, mark)) = f.forgotten {
                    assert_eq!((forgotten.map(|t| t.kind), mark), (Some(AgentKind::Content), None), "{what}: the first handler's list is no longer the mark's");
                }
                assert_eq!(f.developer, (None, None), "{what}: the developer's own process");
                assert_eq!(f.developers_child, (None, None), "{what}: the same program, started by the developer's process, is in no session");
            }
            let ids: Vec<&str> = ROWS.iter().flat_map(|r| r.ids.iter().copied()).collect();
            for id in ["T1189", "T1203", "T1566", "T1566.001", "T1566.002", "T1566.003"] {
                assert!(ids.contains(&id), "{id} has no row");
            }
        }

        /// With no handler named, which is what the switch off leaves, the
        /// same walk marks nothing and starts no session, and the switch
        /// off takes no handler and says nothing at the start.
        #[test]
        fn with_the_switch_off_or_no_handler_the_same_walk_marks_nothing() {
            for row in ROWS {
                let what = row.ids.join(" ");
                let mut tr = tracker(&[]);
                let f = walk(&mut tr, row);
                let nothing = || (None, None);
                assert_eq!((f.own, f.listed, f.helper, f.payload, f.below, f.developer, f.developers_child), (nothing(), nothing(), nothing(), nothing(), None, nothing(), nothing()), "{what}");
                assert_eq!(f.handed, row.then.map(|_| nothing()), "{what}");
            }
            let c = |args: &[&str]| crate::config::parse_args(args.iter().map(std::ffi::OsString::from));
            let off = match c(&["--enforce", "--default-roots"]) {
                Ok(crate::config::Command::Run(c)) => *c,
                other => panic!("{other:?}"),
            };
            assert_eq!((off.content, off.handlers.len(), start_line(&off, &[], true)), (Setting::Off, 0, None));
            assert!(c(&["--enforce", "--default-roots", "--handler", "browser=own:/usr/bin/timeout"]).is_err(), "a handler with the switch off is refused");
            assert!(c(&["--enforce", "--default-roots", "--content-sessions", "told"]).is_err(), "the switch on with no handler is refused");
        }

        /// A content session's open of a credential, as its setting says:
        /// refused as in any session under `refused`, let through and told
        /// under the same rule under `told`; the profile of the kind
        /// refuses what scripts read and tells every block, and the
        /// developer's own open is allowed under both.
        #[test]
        fn a_content_sessions_credential_open_is_told_or_refused_as_its_setting_says() {
            let path = "/home/dev/.aws/credentials";
            let tag = |kind| AgentTag { kind, session: "103.2".into(), root_token: token(103), outer: None };
            let decide = |agent: Option<&AgentTag>, setting: Setting| {
                let d = policy::decide_open_on(policy::Platform::Linux, path, agent, &policy::Code::UNKNOWN, &[]);
                Switches { content: setting, ..Switches::OFF }.shape_on(policy::Platform::Linux, d, agent)
            };
            let content = tag(AgentKind::Content);
            let (refused, told) = (decide(Some(&content), Setting::Refused), decide(Some(&content), Setting::Told));
            assert_eq!((refused.would, told.would), (Verdict::Deny, Verdict::Log));
            assert!(refused.rule.is_some() && refused.rule == told.rule, "{refused:?} {told:?}");
            let agent = tag(AgentKind::ClaudeCode);
            for setting in [Setting::Told, Setting::Refused] {
                assert_eq!(decide(Some(&agent), setting).would, Verdict::Deny, "the switch is the content kind's alone");
                assert_eq!(decide(None, setting).would, Verdict::Allow, "the developer's own open");
            }
            for rule in policy::footholds::ALWAYS_REFUSED_ON_LINUX {
                let denied = policy::Decision { would: Verdict::Deny, rule: Some(rule), reason: "refused" };
                for setting in [Setting::Told, Setting::Refused] {
                    let shaped = Switches { content: setting, ..Switches::OFF }.shape_on(policy::Platform::Linux, denied, Some(&content));
                    assert_eq!(shaped.would, Verdict::Deny, "{rule} is no setting's to tell");
                }
            }
            let p = AgentKind::Content.profile();
            assert!(p.secret_reads_refused && p.notified == Notified::Every && !p.exception && !p.pause, "{p:?}");
        }
    }
}
