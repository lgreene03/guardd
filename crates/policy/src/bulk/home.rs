//! An `rm` of a whole home folder, a part of rule R-014. The count stops a
//! delete only once many files are gone, and a recursive `rm` begins with the
//! deepest ones, so an `rm` is also judged by its arguments before it starts.
//! It is refused whole where a target is a home folder, a folder above one, or
//! a folder that the system or a desktop keeps directly in a home.
//!
//! The shell has expanded every variable, tilde and wildcard by then. This is
//! for mistakes: a renamed copy, a link that leads to a home, and every other
//! program that deletes are left to the count.

use super::{OF_A_HOME, RULE, spelt};
use crate::{AgentKind, AgentTag, Decision, Platform, Protected, Verdict};

/// What a record and a block say of this refusal.
pub const HOME: &str = "home";

pub const REFUSED: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(RULE),
    reason: "an rm of a whole home folder, or of one of its standard folders",
};

pub const PROTECTED: Protected = Protected { what: "home folder", ..super::BULK };

const NAMES: [&str; 2] = ["rm", "grm"];
/// Programs that are many in one, and run the one their first argument names.
const MANY_IN_ONE: [&str; 3] = ["busybox", "coreutils", "toybox"];
/// What coreutils is given, before the script's own path, where its `rm` is a
/// script of one line.
const AS_A_SCRIPT: &str = "--coreutils-prog-shebang=rm";

/// The folders each home is in, and root's own home.
const MACOS: [&[&str]; 4] = [&["users"], &["system", "volumes", "data", "users"], &["private", "var", "root"], &["var", "root"]];
const LINUX: [&[&str]; 2] = [&["home"], &["root"]];

/// What follows `rm` in `args`, argv[0] first, where the program at `path`
/// run with them is `rm`, by its file's name or the name it is called by.
pub fn given<'a>(path: &str, args: &'a [String]) -> Option<&'a [String]> {
    let name = |p: &str| p.rsplit('/').next().unwrap_or_default().to_owned();
    let rm = |p: &String| NAMES.contains(&name(p).as_str());
    if rm(&path.to_owned()) || args.first().is_some_and(rm) {
        return Some(args.get(1..).unwrap_or_default());
    }
    let many = MANY_IN_ONE.contains(&name(path).as_str());
    if many && args.get(1).is_some_and(|a| a == AS_A_SCRIPT) {
        return Some(args.get(3..).unwrap_or_default());
    }
    (many && args.get(1).is_some_and(rm)).then(|| &args[2..])
}

/// The targets among `args`, what follows `rm`, that are refused, but for one
/// its caller knows the session made. The last argument is not judged unless
/// they were read `whole`, since it may be cut. `cwd` is the folder a relative
/// one is below, and `named` gives a path as the rules name it.
pub fn targets(platform: Platform, (args, whole): (&[String], bool), cwd: Option<&str>, named: impl Fn(&str) -> String) -> impl Iterator<Item = String> {
    let args = if whole { args } else { args.split_last().map_or(args, |(_, read)| read) };
    let mut options = true;
    args.iter().filter_map(move |a| {
        if options && a.starts_with('-') {
            options = a != "--";
            return None;
        }
        // rm never removes these, and a wildcard for hidden files can give them.
        if matches!(a.rsplit('/').next(), Some("." | "..")) {
            return None;
        }
        let path = match a.as_bytes().first()? {
            b'/' => a.clone(),
            _ => format!("{}/{a}", cwd?),
        };
        let path = format!("/{}", spelt(&path)?.join("/"));
        is_kept(platform, &named(&path)).then_some(path)
    })
}

/// Whether `at` is the folder of keys a CI job's step takes away as it ends.
pub fn a_steps_keys(tag: &AgentTag, at: &str) -> bool {
    tag.kind == AgentKind::CiStep && at.ends_with("/.ssh")
}

/// Whether `path` is a home folder on either system, for words alone.
pub fn is_home(path: &str) -> bool {
    let parts = crate::normalise(path).unwrap_or_default();
    [Platform::MacOs, Platform::Linux].iter().any(|p| crate::below_home(*p, &parts).is_some_and(<[String]>::is_empty))
}

/// Whether the folder at `path` is a home, above one, or one of a home's own.
fn is_kept(platform: Platform, path: &str) -> bool {
    let parts = crate::normalise(path).unwrap_or_default();
    let homes: &[&[&str]] = if platform == Platform::MacOs { &MACOS } else { &LINUX };
    let above = homes.iter().any(|h| parts.len() <= h.len() && parts.iter().zip(*h).all(|(a, b)| a == b));
    // Linux tells `public`, a site's own folder, from `Public`.
    let as_made = platform == Platform::MacOs || !path.rsplit('/').next().is_some_and(|n| n.starts_with(|c: char| c.is_ascii_lowercase()));
    above
        || match crate::below_home(platform, &parts) {
            Some([]) => true,
            Some([one]) => (as_made && OF_A_HOME.contains(&one.as_str())) || [".ssh", ".config"].contains(&one.as_str()) || (platform == Platform::MacOs && one == "library"),
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(platform: Platform, cwd: &str, line: &[&str]) -> Option<String> {
        let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
        targets(platform, (given(line[0], &args)?, true), Some(cwd), str::to_owned).next()
    }

    /// Each line on both systems, as the shell has expanded it, `@` standing
    /// for the developer's home and `^` for the folder of homes: where it
    /// runs, what is run, and the target refused, if one is.
    #[test]
    fn an_rm_of_a_home_is_refused_and_ordinary_ones_go_on() {
        let lines: &[(&str, &[&str], Option<&str>)] = &[
            ("@/app", &["rm", "-rf", "@"], Some("@")),
            ("@/app", &["rm", "-rf", "old", "tests", "patches", "@/"], Some("@")),
            ("@/app", &["rm", "-rf", "/"], Some("/")),
            ("@/app", &["rm", "-rf", "--no-preserve-root", "/"], Some("/")),
            ("@/app", &["rm", "-r", "^"], Some("^")),
            ("@/app", &["rm", "-rf", "^/other"], Some("^/other")),
            ("@/app", &["rm", "-rf", "../"], Some("@")),
            ("@/app", &["rm", "-rf", "./../../dev/"], Some("@")),
            ("@/app", &["rm", "-rf", "x", "--", "@"], Some("@")),
            ("@/app", &["rm", "@", "-rf"], Some("@")),
            ("@", &["rm", "-rf", "app", "Desktop", "notes.txt"], Some("@/Desktop")),
            ("@", &["rm", "-rf", "./Documents/"], Some("@/Documents")),
            ("/tmp", &["rm", "-rf", "@/Downloads"], Some("@/Downloads")),
            ("/tmp", &["rm", "-rf", "@/.ssh"], Some("@/.ssh")),
            ("/tmp", &["rm", "-rf", "@/.config"], Some("@/.config")),
            ("@/app", &["/usr/local/bin/grm", "-rf", "@"], Some("@")),
            // Build, dependency, cache and temporary folders, and a made-up
            // home in one.
            ("@/app", &["rm", "-rf", "target", "node_modules", "./dist", "@/.cache/uv"], None),
            ("@/app", &["rm", "-rf", "/tmp/build.x1", "/tmp/home/dev", "/tmp/home"], None),
            // A wildcard for hidden files gives these two in some shells.
            ("@/app", &["rm", "-rf", ".", "..", ".git", ".env", "src"], None),
            ("@/Documents/app", &["rm", "-rf", "./src", "./.", "./..", "./.git"], None),
            // The project itself, another, a worktree, and a tool's own folder.
            ("@/app", &["rm", "-rf", "@/app", "@/other", "../app-worktree", ".git/index.lock"], None),
            ("/", &["rm", "-rf", "@/.nvm", "@/.cargo"], None),
            // What is in a standard folder, and a project's folder of the name.
            ("@/app", &["rm", "-f", "@/Downloads/a.zip", "@/.ssh/known_hosts.old", "@/.config/tool"], None),
            ("@/app", &["rm", "-rf", "Documents", "public", "Library", ".config"], None),
            // A folder named with a tilde, and a variable that was empty.
            ("@/app", &["rm", "-rf", "./~", "~"], None),
            ("@", &["rm", "-f", ""], None),
            // After the double hyphen a hyphen begins a name.
            ("@/app", &["rm", "--", "-rf", "-"], None),
            ("@", &["rm", "--help"], None),
            ("@", &["rm"], None),
            ("@/app", &["ls", "-la", "@"], None),
        ];
        for (platform, homes) in [(Platform::MacOs, "/Users"), (Platform::Linux, "/home")] {
            let of = |s: &str| s.replace('@', &format!("{homes}/dev")).replace('^', homes);
            for (cwd, line, refused) in lines {
                let line: Vec<String> = line.iter().map(|a| of(a)).collect();
                let given: Vec<&str> = line.iter().map(String::as_str).collect();
                assert_eq!(judged(platform, &of(cwd), &given), refused.map(of), "{platform:?} in {cwd}: {given:?}");
            }
        }
    }

    #[test]
    fn each_system_keeps_its_own_places() {
        let (mac, linux) = (|at| judged(Platform::MacOs, "/", &["rm", "-rf", at]).is_some(), |at| judged(Platform::Linux, "/", &["rm", "-rf", at]).is_some());
        for at in ["/Users/dev/Library", "/users/DEV", "/System/Volumes/Data/Users/dev", "/System/Volumes/Data", "/private/var", "/var/root", "/private/var/root/Documents", "/Users/dev/documents"] {
            assert!(mac(at) && !linux(at), "{at}");
        }
        for at in ["/home", "/root", "/root/.ssh", "/home/dev/Documents"] {
            assert!(linux(at) && !mac(at), "{at}");
        }
        for at in ["/Users/dev/Library/Caches", "/home/dev/Library", "/home/dev/public", "/private/tmp", "/private/var/folders", "/var/lib", "/opt", "/Volumes/disk"] {
            assert!(!mac(at) && !linux(at), "{at}");
        }
    }

    #[test]
    fn rm_is_known_by_its_file_or_the_name_it_is_called_by() {
        let of = |path: &str, line: &[&str]| given(path, &line.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>()).map(<[String]>::to_vec);
        let rest = Some(vec!["-r".to_owned(), "/x".to_owned()]);
        assert_eq!(of("/bin/rm", &["anything", "-r", "/x"]), rest);
        assert_eq!(of("/opt/homebrew/Cellar/coreutils/9.8/bin/grm", &["grm", "-r", "/x"]), rest);
        assert_eq!(of("/usr/lib/cargo/bin/coreutils", &["rm", "-r", "/x"]), rest);
        assert_eq!(of("/usr/bin/coreutils", &["coreutils", "rm", "-r", "/x"]), rest);
        assert_eq!(of("/bin/busybox", &["/bin/busybox", "rm", "-r", "/x"]), rest);
        assert_eq!(of("/usr/bin/coreutils", &["/usr/bin/coreutils", AS_A_SCRIPT, "/usr/bin/rm", "-r", "/x"]), rest);
        for (path, line) in [("/usr/bin/git", &["git", "rm", "-r", "/x"][..]), ("/usr/bin/find", &["find", "/x", "-delete"]), ("/bin/busybox", &["busybox", "ls", "rm"]), ("/bin/rmdir", &["rmdir", "/x"])] {
            assert_eq!(of(path, line), None, "{line:?}");
        }
        assert_eq!(of("/bin/rm", &[]), Some(Vec::new()), "no argument could be read");
    }

    #[test]
    fn arguments_cut_short_are_judged_as_far_as_read() {
        let args = |line: &[&str]| line.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        let of = |line: &[&str], whole, cwd| targets(Platform::Linux, (&args(line), whole), cwd, str::to_owned).next();
        // The last may be the start of a longer path.
        assert_eq!(of(&["-rf", "/tmp/a", "/home/dev"], false, None), None);
        assert_eq!(of(&["-rf", "/home/dev", "/tmp/a"], false, None).as_deref(), Some("/home/dev"));
        assert_eq!(of(&[], false, None), None);
        assert_eq!(of(&["-rf", ".."], true, None), None, "a relative one with no folder known");
    }

    #[test]
    fn a_home_that_lies_elsewhere_is_judged_as_it_is_named() {
        let elsewhere = ["/srv/people/dev".to_owned(), "/srv/people/dev/x".to_owned()];
        let named = |at: &str| at.replace("/srv/people", "/home");
        assert_eq!(targets(Platform::Linux, (&elsewhere, true), None, named).collect::<Vec<_>>(), ["/srv/people/dev"], "named as it was given");
    }
}
