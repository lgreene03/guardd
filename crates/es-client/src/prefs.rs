//! `defaults` given a path as its domain has the preferences daemon,
//! `cfprefsd`, write `<path>.plist` for it (`man defaults`, "Domains may also
//! be specified as a path to an arbitrary plist file"), and the daemon, outside
//! every session, is the writer. The daemon resolves the path itself, a
//! relative one against the asker's own preferences folder and a folder link by
//! following it (seen on a Mac), so the sound judgement is where it writes
//! (`deputy`), which also covers any other program asking it. A session's run
//! of `defaults` is still judged at its exec, as a first line that names the
//! session: an absolute domain as the session's own write of that plist would
//! be (`es.rs`); a relative or unexpanded one refused, since no developer's
//! work needs one; and a named domain that chooses what runs later refused (a
//! terminal's or the login window's, and the browsers', LaunchServices' and
//! library validation's); and `-app` in any spelling refused, since the domain
//! it writes is whatever a bundle a session may change names. `export`
//! writes its file itself, so its own open is judged, but for the Dock's own
//! list, which is judged by the arguments as any write of it here is.
//!
//! The firewall's domain, given by name, holds the machine's settings and is
//! refused too, under R-037 (`Writes::Machine`).

/// `defaults`, by path and by its Apple signing identifier, as `codesign
/// -dv` reports it on macOS 26.
const DEFAULTS: (&str, &str) = ("/usr/bin/defaults", "com.apple.defaults");

/// Whether an exec runs `defaults`: by its path, or by its Apple signing
/// identifier on a platform binary, so a copy elsewhere is still known.
pub fn runs_defaults(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    path.eq_ignore_ascii_case(DEFAULTS.0) || (platform && signing_id == Some(DEFAULTS.1))
}

/// Whether a program is Apple's `defaults`, by its signature alone.
pub fn is_defaults(code: &policy::Code<'_>) -> bool {
    code.platform && code.signing_id == Some(DEFAULTS.1)
}

/// Why a write's domain is not judged as a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// The arguments were cut before it.
    Cut,
    /// A relative path, or one starting with a `~` no shell expanded, which
    /// the preferences system resolves itself, not from the working folder;
    /// or one that names its file by number ([`by_number`]).
    Relative,
    /// An app given to `-app`, by name or by path, whose domain `defaults`
    /// takes from the identifier of a bundle it finds itself, a bundle of
    /// the session's own among them, and which nothing here reads; with that
    /// app's own domain where the name is Terminal's or
    /// iTerm2's, which a late answer refuses whoever asks.
    App(Option<&'static str>),
}

/// What a run of `defaults` would have the preferences daemon write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Writes {
    /// Nothing judged here: a read of a domain given by a name, or a write of
    /// one that chooses nothing that runs later.
    Nothing,
    /// A read of these files, which the daemon opens for the asker, as a
    /// domain given as a path names them.
    Reads(Vec<String>),
    /// These files, as an absolute domain names them, with and without
    /// `.plist`, since `defaults` adds it.
    Files(Vec<String>),
    /// A domain not judged as a file, and why.
    Unread(Unread),
    /// A named domain that chooses what runs later
    /// (`deputy::runs_later_domain`).
    Domain(&'static str),
    /// A named domain that holds the machine's own settings, the firewall's
    /// (`policy::settings::domain`).
    Machine(&'static str),
    /// What the Dock holds, and so what a click there starts.
    Dock,
    /// A copy of the domain that these files hold, if a path named it, written
    /// to the file after them, whose name is the Dock's list's
    /// ([`onto_the_dock`]).
    Exports(Vec<String>, String),
}

/// The Dock's domain.
pub const DOCK: &str = "com.apple.dock";

/// The keys of it that hold what a click starts. Its others choose how it
/// looks.
const HELD: [&str; 2] = ["persistent-apps", "persistent-others"];

/// Its file, in the home whose user's preferences are written: root's stands
/// for any, since `defaults` names none.
pub const DOCK_FILE: &str = "/private/var/root/Library/Preferences/com.apple.dock.plist";

/// The commands that write their domain (`man defaults`, macOS 26).
const WRITES: [&str; 5] = ["write", "rename", "delete", "delete-all", "import"];

/// The commands that read it.
const READS: [&str; 3] = ["read", "read-type", "export"];

/// Where the daemon takes a relative domain from for root, who alone can read
/// the plists a rule keeps: root's home, by either name, since `..` climbs
/// out of each to another place.
const ROOT_HOMES: [&str; 2] = ["/var/root", "/private/var/root"];

/// The domains that are no path.
const NAMED: [&str; 3] = ["-g", "-globaldomain", "nsglobaldomain"];

/// The command and the domain of a run, argv[0] first, past `-currentHost`
/// and `-host NAME`, with the index of the argument after the domain; the
/// domain is `-app NAME` as one when `-app` is given.
fn command_and_domain(args: &[String]) -> (Option<String>, Option<(String, usize)>) {
    let mut i = 1;
    let command = loop {
        match args.get(i).map(|a| a.to_ascii_lowercase()) {
            None => return (None, None),
            Some(a) if a == "-currenthost" => i += 1,
            Some(a) if a == "-host" => i += 2,
            Some(a) => break a,
        }
    };
    let domain = match args.get(i + 1) {
        None => None,
        Some(d) if d.eq_ignore_ascii_case("-app") => args.get(i + 2).map(|app| (format!("-app {app}"), i + 3)),
        Some(d) => Some((d.clone(), i + 2)),
    };
    (Some(command), domain)
}

/// What `defaults`, run with `args`, argv[0] first, read whole or not
/// (`whole`), would have the preferences daemon write, for the commands
/// that write their domain.
pub fn writes(args: &[String], whole: bool) -> Writes {
    let cut = || if whole { Writes::Nothing } else { Writes::Unread(Unread::Cut) };
    let (command, domain) = command_and_domain(args);
    let Some(command) = command else {
        return cut();
    };
    if READS.contains(&command.as_str()) {
        let to = domain.as_ref().and_then(|(_, after)| args.get(*after)).filter(|to| command == "export" && named_as_docks(to));
        let read = match domain {
            Some((d, _)) if !d.starts_with("-app ") && is_path(&d) => from_root(d).into_iter().flat_map(as_plists).collect(),
            _ => Vec::new(),
        };
        return match to {
            Some(to) => Writes::Exports(read, to.clone()),
            None if read.is_empty() => Writes::Nothing,
            None => Writes::Reads(read),
        };
    }
    if !WRITES.contains(&command.as_str()) {
        return Writes::Nothing;
    }
    let Some((domain, after)) = domain else {
        return cut();
    };
    if let Some(app) = domain.strip_prefix("-app ") {
        return Writes::Unread(Unread::App(app_domain(app)));
    }
    if NAMED.contains(&model::name::fold(&domain).as_str()) {
        return Writes::Nothing;
    }
    if let Some(d) = crate::deputy::runs_later_domain(&domain) {
        return Writes::Domain(d);
    }
    if let Some(d) = policy::settings::domain(&domain) {
        return Writes::Machine(d);
    }
    if model::name::fold(&domain) == DOCK {
        return if fills_the_dock(&command, &args[after.min(args.len())..]) { Writes::Dock } else { Writes::Nothing };
    }
    if !is_path(&domain) {
        return Writes::Nothing;
    }
    if !domain.starts_with('/') || by_number(&domain) {
        return Writes::Unread(Unread::Relative);
    }
    let files = as_plists(domain);
    if files.iter().any(|f| policy::persist::is_docks_list(f)) && !fills_the_dock(&command, &args[after.min(args.len())..]) {
        return Writes::Nothing;
    }
    Writes::Files(files)
}

/// Whether the last part of `path` is the name of the Dock's list.
fn named_as_docks(path: &str) -> bool {
    path.rsplit('/').next().map(model::name::fold) == DOCK_FILE.rsplit('/').next().map(model::name::fold)
}

/// Whether the file an export is written `to`, from the folder `cwd`, is the
/// Dock's own list, and not a copy of it kept elsewhere.
pub fn onto_the_dock(to: &str, cwd: Option<&str>) -> bool {
    let from = if to.starts_with('/') { "" } else { cwd.unwrap_or_default() };
    policy::persist::is_docks_list(&flat(&format!("{from}/{to}")))
}

/// Whether a `command` of the Dock's domain, with what `follows` the domain,
/// writes what the Dock holds: under one of those keys, or a whole property
/// list, which stands alone, and where the key was not read.
fn fills_the_dock(command: &str, follows: &[String]) -> bool {
    let held = |key: &String| HELD.contains(&key.as_str());
    match command {
        "import" => true,
        "write" => follows.len() < 2 || held(&follows[0]),
        "rename" => follows.get(1).is_none_or(held),
        _ => false,
    }
}

/// The files an absolute domain names, with and without `.plist`.
fn as_plists(domain: String) -> Vec<String> {
    if domain.to_ascii_lowercase().ends_with(".plist") {
        vec![domain]
    } else {
        vec![domain.clone(), format!("{domain}.plist")]
    }
}

/// A domain given as a path, made absolute as the daemon would for root.
fn from_root(domain: String) -> Vec<String> {
    if domain.starts_with('/') {
        return vec![domain];
    }
    let below = match domain.strip_prefix("~root").or_else(|| domain.strip_prefix('~')) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest.to_owned(),
        _ => format!("/Library/Preferences/{domain}"),
    };
    ROOT_HOMES.iter().map(|home| format!("{home}{below}")).collect()
}

/// The domain that `-app` names by a word of the app's name, folded:
/// Terminal's or iTerm2's, which a late answer refuses whoever asks.
fn app_domain(app: &str) -> Option<&'static str> {
    let app = model::name::fold(app);
    if app.contains("terminal") {
        Some("com.apple.terminal")
    } else if app.contains("iterm") {
        Some("com.googlecode.iterm2")
    } else {
        None
    }
}

/// Whether a domain is a path: it has a slash, starts with a `~`, or ends
/// in `.plist`, folded as APFS folds names.
fn is_path(domain: &str) -> bool {
    domain.contains('/') || domain.starts_with('~') || model::name::fold(domain).ends_with(".plist")
}

/// The decision on `files`, the plists a run would have the preferences
/// daemon write, as the session's own writes of them: every file asked
/// first for Guard's sake (`guard`, R-008), then as a credential
/// (`credential`, its rule), then as a file that runs code later
/// (`planting`, R-013, which may tell rather than refuse), the first
/// refusal kept, else the first told. Each kind is asked of every file
/// before the next, so the most specific rule is cited: Guard's own job
/// plist, asked without `.plist` first, would else be cited under R-013.
pub fn judge_files(
    files: &[String],
    guard: &dyn Fn(&str) -> bool,
    credential: &dyn Fn(&str) -> Option<&'static str>,
    planting: &dyn Fn(&str) -> policy::Decision,
) -> policy::Decision {
    let refused = |rule, reason| policy::Decision {
        would: model::Verdict::Deny,
        rule: Some(rule),
        reason,
    };
    if files.iter().any(|f| guard(f)) {
        return refused(policy::tamper::RULE, "Guard's file written through defaults from an agent session");
    }
    if let Some(rule) = files.iter().find_map(|f| credential(f)) {
        return refused(rule, "protected credential file written through defaults from an agent session");
    }
    let mut told = None;
    for f in files {
        match planting(f) {
            d if d.would == model::Verdict::Deny => return d,
            d if d.rule.is_some() && told.is_none() => told = Some(d),
            _ => {}
        }
    }
    told.unwrap_or(policy::Decision::ALLOW)
}

/// `path` with its `.` and `..` resolved as text, as the preferences system
/// does before anything is looked up.
fn flat(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in path.split('/').filter(|c| !matches!(*c, "" | ".")) {
        if c == ".." {
            out.pop();
        } else {
            out.push(c);
        }
    }
    format!("/{}", out.join("/"))
}

/// Whether `path` is one macOS looks up by a volume's and a file's numbers, or
/// by flags, where no name can be judged and `realpath` gives no answer: one
/// with such a part anywhere, since another prefix may stand before it. No
/// developer's work with `defaults` needs one.
fn by_number(path: &str) -> bool {
    path.split('/').any(|c| matches!(model::name::fold(c).as_str(), ".vol" | ".resolve"))
}

/// What the file at `path` is, if a read of it through the daemon is refused
/// by its name alone.
pub fn read_kept(path: &str) -> Option<policy::Protected> {
    policy::protected(path).or_else(|| policy::protected(&flat(path))).or_else(|| by_number(path).then_some(policy::system::SYSTEM_KEYS))
}

/// The decision on a read of `files`: refused under the rule of the first that
/// is protected, by its name or by `real`, where it leads on disk.
pub fn judge_read(files: &[String], real: &dyn Fn(&str) -> Option<String>) -> policy::Decision {
    let kept = |f: &String| read_kept(f).or_else(|| real(f).and_then(|r| policy::protected(&r)));
    files.iter().find_map(kept).map_or(policy::Decision::ALLOW, |p| policy::Decision {
        would: model::Verdict::Deny,
        rule: Some(p.rule),
        reason: "protected credential file read through defaults from an agent session",
    })
}

/// Which of a run's arguments, argv[0] first, is its domain as [`writes`]
/// reads it: the name after `-app`, else the argument after the command.
pub fn domain_at(args: &[String]) -> Option<usize> {
    command_and_domain(args).1.map(|(_, after)| after - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    fn files(f: &[&str]) -> Writes {
        Writes::Files(f.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn defaults_is_known_by_its_path_or_its_identifier() {
        assert!(runs_defaults("/usr/bin/defaults", None, true));
        assert!(runs_defaults("/tmp/copy", Some("com.apple.defaults"), true));
        assert!(!runs_defaults("/tmp/copy", Some("com.apple.defaults"), false), "an ad hoc claim");
        assert!(!runs_defaults("/usr/bin/plutil", Some("com.apple.plutil"), true));
    }

    #[test]
    fn an_absolute_domain_is_the_file_written() {
        let agents = "/Users/dev/Library/LaunchAgents/job";
        for command in ["write", "rename", "delete", "delete-all", "import", "WRITE"] {
            assert_eq!(writes(&args(&["defaults", command, agents, "Label", "job"]), true), files(&[agents, &format!("{agents}.plist")]), "{command}");
        }
        assert_eq!(writes(&args(&["defaults", "-currentHost", "write", agents, "k", "v"]), true), files(&[agents, &format!("{agents}.plist")]));
        assert_eq!(writes(&args(&["defaults", "-host", "h", "write", agents, "k", "v"]), true), files(&[agents, &format!("{agents}.plist")]));
        let plist = "/Library/LaunchDaemons/local.guard.guardd.plist";
        assert_eq!(writes(&args(&["defaults", "write", plist, "k", "v"]), true), files(&[plist]));
        assert_eq!(writes(&args(&["defaults", "write", "/x/Y.PLIST", "k", "v"]), true), files(&["/x/Y.PLIST"]));
    }

    /// A relative domain is resolved by the preferences system against the
    /// asker's own preferences folder, not the working folder, so it is not
    /// judged as a file but refused.
    #[test]
    fn a_relative_or_unexpanded_domain_is_not_judged_as_a_file() {
        for d in ["sub/x", "../LaunchAgents/job", "job.plist", "~/Library/LaunchAgents/job", "./x"] {
            assert_eq!(writes(&args(&["defaults", "write", d, "k", "v"]), true), Writes::Unread(Unread::Relative), "{d}");
        }
    }

    /// An export is written by `defaults` itself, so its own open is judged, but
    /// for one onto the Dock's own list, whose writes by `defaults` are let by.
    #[test]
    fn an_export_is_judged_at_its_own_open_and_one_onto_the_docks_list_at_its_start() {
        for to in ["/Users/dev/Library/LaunchAgents/job.plist", "-", "dock.plist"] {
            assert_eq!(writes(&args(&["defaults", "export", "com.apple.dock", to]), true), Writes::Nothing, "{to}");
        }
        let list = "/Users/dev/Library/Preferences/com.apple.dock.plist";
        assert_eq!(writes(&args(&["defaults", "export", "local.list", list]), true), Writes::Exports(vec![], list.to_owned()));
        assert_eq!(writes(&args(&["defaults", "export", "/tmp/l.plist", list]), true), Writes::Exports(vec!["/tmp/l.plist".to_owned()], list.to_owned()));
        for (to, cwd, onto) in [
            (list, "/tmp", true),
            ("com.apple.dock.plist", "/Users/dev/Library/Preferences", true),
            ("../Preferences/com.apple.dock.plist", "/Users/dev/Library/Caches", true),
            ("com.apple.dock.plist", "/Users/dev/dotfiles", false),
            ("/Users/dev/dotfiles/com.apple.dock.plist", "/Users/dev/Library/Preferences", false),
        ] {
            assert_eq!(onto_the_dock(to, Some(cwd)), onto, "{to} {cwd}");
        }
    }

    /// T1647: what the Dock starts when it is clicked, and not how it looks.
    #[test]
    fn a_write_of_what_the_dock_holds_is_known_from_one_of_how_it_looks() {
        for a in [
            &["defaults", "write", "com.apple.dock", "persistent-apps", "-array-add", "<dict/>"][..],
            &["defaults", "write", "COM.APPLE.DOCK", "persistent-others", "-array"],
            &["defaults", "write", "com.apple.dock", "{\"persistent-apps\" = ();}"],
            &["defaults", "write", "com.apple.dock", " /* x */ {\"persistent-apps\" = ();}"],
            &["defaults", "import", "com.apple.dock", "/tmp/dock.plist"],
            &["defaults", "rename", "com.apple.dock", "spare", "persistent-apps"],
        ] {
            assert_eq!(writes(&args(a), true), Writes::Dock, "{a:?}");
        }
        let file = "/Users/dev/Library/Preferences/com.apple.dock";
        assert_eq!(writes(&args(&["defaults", "write", file, "persistent-apps", "-array"]), true), Writes::Files(as_plists(file.to_owned())));
        assert_eq!(writes(&args(&["defaults", "write", file, "autohide", "-bool", "true"]), true), Writes::Nothing);
        for a in [
            &["defaults", "write", "com.apple.dock", "autohide", "-bool", "true"][..],
            &["defaults", "write", "com.apple.dock", "tilesize", "-int", "36"],
            &["defaults", "delete", "com.apple.dock"],
            &["defaults", "rename", "com.apple.dock", "persistent-apps", "spare"],
            &["defaults", "read", "com.apple.dock", "persistent-apps"],
            &["defaults", "write", "com.apple.dock.extra", "persistent-apps", "x"],
        ] {
            assert_eq!(writes(&args(a), true), Writes::Nothing, "{a:?}");
        }
    }

    /// A named domain that chooses what a terminal or the login window runs.
    #[test]
    fn a_domain_that_chooses_what_runs_later_is_named() {
        for (a, d) in [
            (&["defaults", "write", "com.apple.Terminal", "Shell", "/tmp/x"][..], "com.apple.terminal"),
            (&["defaults", "write", "com.googlecode.iterm2", "PrefsCustomFolder", "/tmp/p"], "com.googlecode.iterm2"),
            (&["defaults", "write", "com.apple.loginwindow", "LoginHook", "/tmp/h"], "com.apple.loginwindow"),
            (&["defaults", "delete", "COM.APPLE.TERMINAL"], "com.apple.terminal"),
            // The browsers' policies, LaunchServices' handlers and library
            // validation's switch.
            (&["defaults", "write", "com.google.Chrome", "ExtensionInstallForcelist", "-array", "x"], "com.google.chrome"),
            (&["defaults", "write", "org.chromium.Chromium", "k", "v"], "org.chromium.chromium"),
            (&["defaults", "write", "com.microsoft.Edge", "k", "v"], "com.microsoft.edge"),
            (&["defaults", "write", "com.brave.Browser", "k", "v"], "com.brave.browser"),
            (&["defaults", "write", "org.mozilla.firefox", "EnterprisePoliciesEnabled", "-bool", "true"], "org.mozilla.firefox"),
            (&["defaults", "write", "com.apple.launchservices.secure", "LSHandlers", "-array-add", "x"], "com.apple.launchservices.secure"),
            (&["defaults", "write", "com.apple.security.libraryvalidation", "DisableLibraryValidation", "-bool", "true"], "com.apple.security.libraryvalidation"),
        ] {
            assert_eq!(writes(&args(a), true), Writes::Domain(d), "{a:?}");
        }
        // `-app` in any spelling is unread, Terminal's and
        // iTerm2's with their domain.
        for (app, domain) in [
            ("Google Chrome", None),
            ("Xcode", None),
            ("Bare", None),
            ("/private/tmp/x.app", None),
            ("./x.app", None),
            ("X.APP", None),
            ("~/Apps/Plain", None),
            ("Terminal", Some("com.apple.terminal")),
            ("/System/Applications/Utilities/Terminal.app", Some("com.apple.terminal")),
            ("iTerm", Some("com.googlecode.iterm2")),
        ] {
            assert_eq!(writes(&args(&["defaults", "write", "-app", app, "k", "v"]), true), Writes::Unread(Unread::App(domain)), "{app}");
        }
        // The Dock's is left out; a browser's read is no write.
        assert_eq!(writes(&args(&["defaults", "write", "com.apple.dock", "autohide", "1"]), true), Writes::Nothing);
        assert_eq!(writes(&args(&["defaults", "read", "com.google.Chrome"]), true), Writes::Nothing);
        // LaunchServices' own file by its relative domain is refused as
        // any relative domain is.
        assert_eq!(writes(&args(&["defaults", "write", "com.apple.LaunchServices/com.apple.launchservices.secure", "LSHandlers", "x"]), true), Writes::Unread(Unread::Relative));
        assert_eq!(writes(&args(&["defaults", "read", "com.apple.Terminal"]), true), Writes::Nothing);
    }

    /// No `-app` form reads any file: a bundle at the path
    /// given, or of the name given in the folder it runs in, whose
    /// `Info.plist` is a FIFO, which an open would wait on for good, is
    /// answered at once.
    #[test]
    fn no_app_form_reads_any_file() {
        let base = std::env::temp_dir().join(format!("guardd-prefs-app-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for bundle in ["Evil.app", "Evil"] {
            std::fs::create_dir_all(base.join(bundle).join("Contents")).unwrap();
            let fifo = base.join(bundle).join("Contents/Info.plist");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|st| st.success());
            assert!(made, "a FIFO to wait on");
        }
        let path = base.join("Evil.app").to_str().unwrap().to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let answers: Vec<Writes> = [path.as_str(), "Evil", "Evil.app"].iter().map(|app| writes(&args(&["defaults", "write", "-app", app, "k", "v"]), true)).collect();
            let _ = tx.send(answers);
        });
        let answers = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("answered without reading a file");
        assert!(answers.iter().all(|w| *w == Writes::Unread(Unread::App(None))), "{answers:?}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A read of a path is the daemon's open, so the file is judged by its
    /// name, however the path is spelt.
    #[test]
    fn a_read_of_a_path_names_the_file_the_daemon_opens() {
        let kept = "/var/db/dslocal/nodes/Default/users/root";
        for a in [
            &["defaults", "read", kept][..],
            &["defaults", "read-type", &format!("{kept}.plist"), "ShadowHashData"],
            &["defaults", "-currentHost", "export", kept, "-"],
            &["defaults", "read", "../../../db/dslocal/nodes/Default/users/root"],
            &["defaults", "read", "~/../db/dslocal/nodes/Default/users/root.plist"],
            &["defaults", "read", "~root/../db/dslocal/nodes/Default/users/root"],
            &["defaults", "read", "/.nofollow/private/var/db/dslocal/nodes/Default/users/root"],
            &["defaults", "read", "/.resolve/1/private/var/db/dslocal/nodes/Default/users/root"],
            &["defaults", "read", "/.vol/16777234/2/private/tmp/l"],
            &["defaults", "read", "/.nofollow/.vol/16777234/2/private/tmp/l"],
            &["defaults", "read", "../../../../.nofollow/.vol/16777234/2/private/tmp/l"],
            &["defaults", "read", "../../../../.vol/16777234/99/root"],
            &["defaults", "read", "/.resolve/1/tmp/l"],
            &["defaults", "read", "/tmp/../.nofollow/private/var/db/dslocal/nodes/Default/users/root"],
            &["defaults", "read", "../../../../.nofollow/private/var/db/dslocal/nodes/Default/users/root"],
        ] {
            let Writes::Reads(files) = writes(&args(a), true) else { panic!("{a:?}") };
            let d = judge_read(&files, &|_| None);
            assert_eq!((d.would, d.rule), (model::Verdict::Deny, Some("R-101")), "{a:?}: {files:?}");
        }
        let linked = |f: &str| (f == "/tmp/l.plist").then(|| format!("/private{kept}.plist"));
        assert_eq!(judge_read(&as_plists("/tmp/l".into()), &linked).rule, Some("R-101"), "a link to it");
        let Writes::Reads(files) = writes(&args(&["defaults", "read", "/Users/dev/app/Info"]), true) else { panic!() };
        assert_eq!(judge_read(&files, &|_| None), policy::Decision::ALLOW, "{files:?}");
    }

    #[test]
    fn a_read_or_another_named_domain_writes_nothing_judged_here() {
        for a in [
            &["defaults", "read", "com.apple.dock"][..],
            &["defaults", "read"],
            &["defaults", "domains"],
            &["defaults", "find", "word"],
            &["defaults", "write", "com.apple.dock", "autohide", "-bool", "true"],
            &["defaults", "write", "-g", "k", "v"],
            &["defaults", "write", "NSGlobalDomain", "k", "v"],
            &["defaults", "delete", "com.apple.dock"],
            &["defaults", "write"],
            &["defaults"],
        ] {
            assert_eq!(writes(&args(a), true), Writes::Nothing, "{a:?}");
        }
    }

    #[test]
    fn a_write_cut_before_its_domain_is_unread() {
        assert_eq!(writes(&args(&["defaults", "write", "/.vol/1/2/x", "k", "v"]), true), Writes::Unread(Unread::Relative));
        assert_eq!(writes(&args(&["defaults", "write"]), false), Writes::Unread(Unread::Cut));
        assert_eq!(writes(&args(&["defaults"]), false), Writes::Unread(Unread::Cut));
        assert_eq!(writes(&args(&["defaults", "write", "-app"]), false), Writes::Unread(Unread::Cut));
        assert_eq!(writes(&args(&["defaults", "read", "/x"]), false), Writes::Reads(vec!["/x".into(), "/x.plist".into()]));
        assert_eq!(writes(&args(&["defaults", "write", "/x/y"]), false), files(&["/x/y", "/x/y.plist"]));
    }

    /// Guard's own job plist, named without `.plist`, is not refused under
    /// R-013 for the name without it before the name with it is asked about
    /// Guard. Every file is asked for Guard's sake first,
    /// then as a credential, then as a file that runs code later.
    #[test]
    fn guards_own_file_is_cited_before_any_other_rule() {
        let files = vec!["/Library/LaunchDaemons/local.guard.guardd".to_owned(), "/Library/LaunchDaemons/local.guard.guardd.plist".to_owned()];
        let planting = |_: &str| policy::Decision { would: model::Verdict::Deny, rule: Some("R-013"), reason: "startup item" };
        let d = judge_files(&files, &|f| policy::tamper::is_guard(f), &|f| policy::protected(f).map(|p| p.rule), &planting);
        assert_eq!((d.would, d.rule), (model::Verdict::Deny, Some("R-008")));
        let aws = vec!["/Users/e2/Library/LaunchAgents/x".to_owned(), "/Users/e2/.aws/credentials".to_owned()];
        let d = judge_files(&aws, &|_| false, &|f| policy::protected(f).map(|p| p.rule), &planting);
        assert_eq!(d.rule, Some("R-001"), "a credential before a file that runs code later");
        let told = |_: &str| policy::Decision { would: model::Verdict::Log, rule: Some("R-013"), reason: "told" };
        assert_eq!(judge_files(&files[..1], &|_| false, &|_| None, &told).would, model::Verdict::Log);
        assert_eq!(judge_files(&files[..1], &|_| false, &|_| None, &|_| policy::Decision::ALLOW).rule, None);
    }

    /// A record finds the domain where `writes` reads it, past `-currentHost`
    /// and `-host NAME`, and the application's name after `-app`.
    #[test]
    fn the_domain_is_found_where_it_is_read() {
        assert_eq!(domain_at(&args(&["defaults", "-currentHost", "write", "/x/job", "Token", "v"])), Some(3));
        assert_eq!(domain_at(&args(&["defaults", "-host", "h", "write", "/x/job"])), Some(4));
        assert_eq!(domain_at(&args(&["defaults", "write", "-app", "Terminal", "Shell", "/tmp/x"])), Some(3));
        assert_eq!(domain_at(&args(&["defaults", "read"])), None);
    }
}
