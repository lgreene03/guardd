//! The start's look for the agents' own programs, which may read their
//! agent's saved login only while they are known by their very files, and for
//! the npm packages of those that are scripts, over which no session may put
//! a link: in the homes, where npm's prefix may be any folder, and where the commands the
//! installers make, and the prefix the developer set npm, lead.

use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use control::agent_places::{COMMANDS, FOLDERS, PLACES, expand, names_in};

use crate::notes::{Ident, Known, walk_places};
use crate::shares::{Fs, Guard, Kind, Placed, RealFs, Table, place};

/// How far below a home its folders are looked in for npm's prefix: the
/// likely ones, `~/X`, first, whatever a large home leaves no room for.
const DEPTHS: [usize; 2] = [1, 3];

/// The most homes elsewhere looked at.
const OTHER_HOMES: usize = 64;

/// The most of `~/.npmrc` read.
const NPMRC: u64 = 64 * 1024;

/// Linux's own, whichever system the tests run on.
const PATH_MAX: usize = 4096;

/// The most looks at the file system in finding one account's npm libraries,
/// and all accounts': its links and its `~/.npmrc` are its own to write, and
/// nothing is marked until this is done.
const LOOKS: usize = 16_384;
const ALL_LOOKS: usize = 4 * LOOKS;

/// The most names in the path of an npm library whose links are noted.
const DEEP: usize = 64;

/// The real file system, for so many looks and no more.
struct Looks(Cell<usize>);

impl Looks {
    fn spend(&self, looks: usize) {
        self.0.set(self.0.get().saturating_sub(looks));
    }
}

impl Fs for Looks {
    fn kind(&self, path: &str) -> io::Result<Kind> {
        if self.0.get() == 0 {
            return Err(io::ErrorKind::QuotaExceeded.into());
        }
        self.spend(1);
        RealFs.kind(path)
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        RealFs.read_link(path)
    }
}

/// Whether a folder may hold a program, or lead to one, so many folders below
/// a home (`policy::persist::leads_to_agent_program_on_linux`).
pub type Leads<'a> = dyn Fn(&str, usize) -> bool + 'a;

/// The homes `passwd` gives people outside `homes`, where Guard watches no
/// place of a home's, but an npm library is an agent's wherever it is.
pub fn other_homes(passwd: &str, homes: &[String]) -> Vec<String> {
    let fields = passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() == 7);
    let theirs = fields.filter(|f| f[2].parse::<u32>().is_ok_and(|uid| (1000..60_000).contains(&uid))).map(|f| f[5].trim_end_matches('/').to_owned());
    theirs.filter(|h| h.starts_with('/') && !homes.contains(h)).take(OTHER_HOMES).collect()
}

/// Pin in `known` each agent's own program or package found, with the identity
/// `ident` gives, and note the links that led there: at most `budget` entries
/// looked at in each walk of the homes and in each account's npm libraries, and
/// four times that in all of those. No account can use up another's share.
/// Gives what was not looked at whole, for the log.
pub fn walk(homes: &[String], elsewhere: &[String], table: &Table, budget: usize, leads: &Leads<'_>, ident: &dyn Fn(&str, bool) -> Ident, known: &mut Known) -> Vec<String> {
    let guard = Guard::of(table.clone());
    let mut short = Vec::new();
    let is_program = policy::persist::marks_agent_install_on_linux;
    let mut roots = homes.to_vec();
    roots.extend(["/home/linuxbrew".into(), "/usr/local/lib".into()]);
    for depth in DEPTHS {
        if !walk_places(&roots, budget, &is_program, &|p| leads(p, depth), ident, known, &guard).complete {
            short.push(format!("the homes, {depth} deep"));
        }
    }
    let (mut looks, mut entries) = (ALL_LOOKS, 4 * budget);
    let accounts = homes.len() + elsewhere.len();
    for (n, home) in homes.iter().chain(elsewhere).enumerate() {
        if !matches!(place(table, &RealFs, home), Placed::Local { dir: true, .. }) {
            continue;
        }
        let Ok(uid) = std::fs::metadata(home).map(|m| m.uid()) else { continue };
        let given = LOOKS.min(looks / (accounts - n));
        let mine = Looks(Cell::new(given));
        let (libraries, links) = libraries(home, uid, table, &mine);
        looks -= given - mine.0.get();
        if mine.0.get() == 0 {
            short.push(format!("the folders the commands and npm's setting of {home} lead to"));
        }
        for link in links {
            known.programs().led_by(link);
        }
        let mut left = budget.min(entries / (accounts - n));
        let count = libraries.len();
        for (i, lib) in libraries.into_iter().enumerate() {
            let walked = walk_places(std::slice::from_ref(&lib), left / (count - i), &is_program, &policy::persist::holds_agent_program_on_linux, ident, known, &guard);
            left -= walked.visited;
            entries -= walked.visited;
            if !walked.complete {
                short.push(lib);
            }
        }
    }
    short
}

/// The npm libraries, `PREFIX/lib`, that the agents' commands of the account
/// whose home is `home` lead to, and that of the prefix its `~/.npmrc` names,
/// each once and by its real path: root's, or that account's own. With them the
/// links on the way to one from npm's prefix, as the commands' folders or
/// `~/.npmrc` name it: no more than the few folders with one name each, not a
/// version manager's, whose links are swapped as it is used. What `looks` has
/// no room for is not found.
fn libraries(home: &str, uid: u32, table: &Table, looks: &Looks) -> (Vec<String>, Vec<String>) {
    let real = |path: &str, folder: bool| match place(table, looks, path) {
        Placed::Local { real, dir } if dir == folder => Some(real),
        _ => None,
    };
    let names = |dir: &str| {
        let names = real(dir, true).map(|d| names_in(d.as_ref())).unwrap_or_default();
        looks.spend(names.len());
        names
    };
    // Those with an npm package.
    let commands = || COMMANDS.split(' ').filter_map(|c| c.split_once(':')).filter(|(kind, _)| ["claude_code", "codex", "gemini_cli", "copilot_cli", "opencode", "cline", "openclaw"].contains(kind)).map(|(_, name)| name);
    let folders = FOLDERS.split(' ').flat_map(|f| expand(&f.replacen('~', home, 1), &names)).filter_map(|f| real(&f, true));
    let mut at: Vec<String> = folders.flat_map(|f| commands().map(move |name| format!("{f}/{name}"))).collect();
    at.extend(PLACES.split(' ').filter_map(|p| p.split_once(':')).flat_map(|(_, p)| expand(&p.replacen('~', home, 1), &names)));
    let mut out: Vec<String> = at.iter().filter_map(|p| real(p, false)).filter_map(|p| Some(format!("{}/lib", p.split_once("/lib/node_modules/")?.0))).collect();
    let set = real(&format!("{home}/.npmrc"), false).and_then(|p| prefix(&p, home)).map(|p| format!("{p}/lib"));
    out.extend(set.as_ref().and_then(|lib| real(lib, true)));
    out.sort();
    out.dedup();
    out.retain(|lib| std::fs::symlink_metadata(lib).is_ok_and(|m| m.uid() == 0 || m.uid() == uid));
    let named = FOLDERS.split(' ').filter(|f| !f.contains('*')).filter_map(|f| f.strip_suffix("/bin")).map(|p| format!("{}/lib", p.replacen('~', home, 1)));
    // A path is looked at once for each name in it.
    let short = |lib: &String| lib.split('/').count() <= DEEP && !lib.split('/').any(|n| n == "..");
    let mut links = Vec::new();
    for lib in named.chain(set).filter(short).filter(|lib| real(lib, true).is_some_and(|r| out.contains(&r))) {
        for end in lib.match_indices('/').map(|(i, _)| i).skip(1).chain([lib.len()]) {
            let Some((folder, name)) = lib[..end].rsplit_once('/') else { continue };
            // As a note names it: by its folder's real path.
            let at = real(folder, true).map(|folder| format!("{}/{name}", folder.trim_end_matches('/')));
            links.extend(at.filter(|at| looks.kind(at).is_ok_and(|k| k == Kind::Link)));
        }
    }
    (out, links)
}

/// The regular file at `file`, opened. Some devices act on being opened, and a
/// pipe waits, so what it is, is looked at first, through a descriptor that
/// opens nothing, and that very file opened after.
#[cfg(target_os = "linux")]
fn regular(file: &str) -> Option<File> {
    use std::os::fd::AsRawFd;
    let looked = open(file, libc::O_PATH | libc::O_NOFOLLOW)?;
    open(&format!("/proc/self/fd/{}", looked.as_raw_fd()), libc::O_NONBLOCK)
}

/// As on Linux, but by the path, for the tests on another system.
#[cfg(not(target_os = "linux"))]
fn regular(file: &str) -> Option<File> {
    std::fs::symlink_metadata(file).ok().filter(|m| m.is_file())?;
    open(file, libc::O_NOFOLLOW | libc::O_NONBLOCK)
}

fn open(path: &str, flags: libc::c_int) -> Option<File> {
    let file = std::fs::OpenOptions::new().read(true).custom_flags(flags | libc::O_CLOEXEC).open(path).ok()?;
    file.metadata().is_ok_and(|m| m.is_file()).then_some(file)
}

/// The prefix the `.npmrc` at `file` sets, as `npm config set prefix` writes
/// it, or with the home as `~` or `${HOME}`; one no call could be given is none.
fn prefix(file: &str, home: &str) -> Option<String> {
    use std::io::Read;
    let mut text = Vec::new();
    regular(file)?.take(NPMRC).read_to_end(&mut text).ok()?;
    let text = String::from_utf8_lossy(&text);
    let set = text.lines().filter_map(|l| l.split_once('=')).rfind(|(k, _)| k.trim() == "prefix")?.1.trim();
    let set = set.trim_matches(|c| c == '"' || c == '\'');
    let of_home = set.strip_prefix("~/").or_else(|| set.strip_prefix("${HOME}/"));
    let set = of_home.map_or_else(|| set.to_owned(), |rest| format!("{home}/{rest}"));
    (set.len() < PATH_MAX).then(|| set.trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Machine(PathBuf);

    impl Machine {
        fn new(name: &str) -> Machine {
            let at = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("guard-agent-walk-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&at);
            std::fs::create_dir_all(at.join("home/dev")).unwrap();
            Machine(at)
        }
        fn at(&self, path: &str) -> String {
            self.0.join(path).to_string_lossy().into_owned()
        }
        fn put(&self, path: &str, text: &str) -> String {
            std::fs::create_dir_all(self.0.join(path).parent().unwrap()).unwrap();
            std::fs::write(self.0.join(path), text).unwrap();
            self.at(path)
        }
        fn link(&self, from: &str, to: &str) {
            std::fs::create_dir_all(self.0.join(from).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(self.0.join(to), self.0.join(from)).unwrap();
        }
        fn mounts(&self, share: &str) -> Table {
            Table::from_bytes(format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {share} rw - nfs4 n:/ rw\n").as_bytes())
        }
        /// The home as the policy sees one, wherever this machine is kept.
        fn leads(&self) -> impl Fn(&str, usize) -> bool + use<> {
            let root = self.at("");
            move |p: &str, depth| p.strip_prefix(&root).is_some_and(|rest| policy::persist::leads_to_agent_program_on_linux(&format!("/{rest}"), depth))
        }
        fn walked(&self, table: &Table, budget: usize) -> (Known, Vec<String>) {
            let mut known = Known::default();
            let short = walk(&[self.at("home/dev")], &[self.at("srv/ann"), self.at("srv/none")], table, budget, &self.leads(), &|_, _| Ident::UNKNOWN, &mut known);
            (known, short)
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn knows(known: &Known, file: &str) -> bool {
        let m = std::fs::metadata(file).unwrap();
        known.known_at((m.dev(), m.ino()), || None) == Some(file)
    }

    const CLAUDE: &str = "lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
    const CODEX: &str = "lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex";

    #[test]
    fn npms_prefix_is_looked_for_three_folders_below_a_home() {
        let m = Machine::new("depth");
        let near = m.put(&format!("home/dev/.tools/{CLAUDE}"), "x");
        let deep = m.put(&format!("home/dev/a/b/c/{CLAUDE}"), "x");
        let deeper = m.put(&format!("home/dev/a/b/c/d/{CLAUDE}"), "x");
        let (known, short) = m.walked(&Table::default(), 1_000);
        assert!(knows(&known, &near) && knows(&known, &deep) && !knows(&known, &deeper));
        assert!(short.is_empty(), "{short:?}");
        assert_eq!(known.programs().files(9), (known.programs().files(9).0, true));
        assert_eq!(known.programs().files(9).0.len(), 2);
    }

    /// Gemini CLI's program is a script, so its package's manifest is what is
    /// known: in the homes, and where its command alone leads, as Homebrew's.
    #[test]
    fn an_agent_that_is_a_script_is_found_by_its_package() {
        const GEMINI: &str = "lib/node_modules/@google/gemini-cli";
        let m = Machine::new("script");
        let near = m.put(&format!("home/dev/.tools/{GEMINI}/package.json"), "{}");
        let cellar = "data/brew/Cellar/gemini-cli/0.74.0/libexec";
        let led = m.put(&format!("{cellar}/{GEMINI}/package.json"), "{}");
        m.put(&format!("{cellar}/{GEMINI}/bundle/gemini.js"), "#!/usr/bin/env node\n");
        m.link("home/dev/.npm-global/bin/gemini", &format!("{cellar}/{GEMINI}/bundle/gemini.js"));
        let (known, short) = m.walked(&Table::default(), 1_000);
        assert!(short.is_empty(), "{short:?}");
        assert!(knows(&known, &near) && knows(&known, &led));
        for above in ["home/dev/.tools", "home/dev/.tools/lib", "data/brew/Cellar/gemini-cli/0.74.0", &format!("{cellar}/lib")] {
            assert!(known.programs().any_below(&m.at(above)), "{above}");
        }
        assert_eq!(known.programs().files(9), (vec![], true), "and is no native program");
    }

    /// Copilot CLI's program is a script, and OpenCode's is not: a prefix that
    /// the command of either alone leads to is found.
    #[test]
    fn a_prefix_that_only_another_agents_command_leads_to_is_found() {
        for (command, package, runs, native) in [("copilot", "@github/copilot", "npm-loader.js", 0), ("opencode", "opencode-ai", "bin/opencode.exe", 1)] {
            let m = Machine::new(command);
            let package = format!("data/npm/lib/node_modules/{package}");
            let manifest = m.put(&format!("{package}/package.json"), "{}");
            m.put(&format!("{package}/{runs}"), "x");
            assert!(!knows(&m.walked(&Table::default(), 1_000).0, &manifest), "nothing leads to it");
            m.link(&format!("home/dev/.local/bin/{command}"), &format!("{package}/{runs}"));
            let known = m.walked(&Table::default(), 1_000).0;
            assert!(knows(&known, &manifest) && known.programs().any_below(&m.at("data/npm")), "{command}");
            assert_eq!(known.programs().files(9).0.len(), native, "{command}");
        }
    }

    /// Where npm's prefix, as the usual folder of commands or `~/.npmrc` names
    /// it, is reached through a link, one put in that link's place is known
    /// too; a version manager's own links are not.
    #[test]
    fn a_link_that_leads_to_npms_prefix_is_known() {
        const GEMINI: &str = "lib/node_modules/@google/gemini-cli";
        let m = Machine::new("through");
        for prefix in ["data/usual", "data/set/npm", "home/dev/.local/share/mise/installs/node/24.1.0"] {
            m.put(&format!("{prefix}/{GEMINI}/package.json"), "{}");
            m.put(&format!("{prefix}/{GEMINI}/bundle/gemini.js"), "x");
            m.link(&format!("{prefix}/bin/gemini"), &format!("{prefix}/{GEMINI}/bundle/gemini.js"));
        }
        m.link("home/dev/.npm-global", "data/usual");
        m.link("home/dev/tools", "data/set");
        m.link("data/set/through", "data/set/npm");
        m.link("home/dev/.local/share/mise/installs/node/24", "home/dev/.local/share/mise/installs/node/24.1.0");
        m.link("home/dev/other", "data/usual");
        m.put("home/dev/.npmrc", "prefix=~/tools/through\n");
        // `~/bin` leads to `~/lib`, a name that is no place of its own.
        m.put(&format!("data/led/{GEMINI}/bundle/gemini.js"), "x");
        m.link("home/dev/bin/gemini", &format!("data/led/{GEMINI}/bundle/gemini.js"));
        m.link("home/dev/lib", "data/led/lib");
        assert!(!policy::persist::places_on(policy::Platform::Linux, "/home/dev/lib", true));
        let known = m.walked(&Table::default(), 1_000).0;
        let below = |p: &str| known.programs().any_below(&m.at(p));
        for link in ["home/dev/.npm-global", "home/dev/tools", "data/set/through", "home/dev/lib"] {
            assert!(below(link), "{link}");
        }
        for link in ["home/dev/.npm-globa", "home/dev/.npm-global/bin", "home/dev/.local/share/mise/installs/node/24", "home/dev/other"] {
            assert!(!below(link), "{link}");
        }
        assert_eq!(known.programs().files(9), (vec![], true));
    }

    /// A prefix outside the homes, or one a link in a home leads to, is found
    /// by the commands that lead there, and by the one npm was set.
    #[test]
    fn a_prefix_a_command_or_npms_setting_leads_to_is_looked_in() {
        let m = Machine::new("led");
        let linked = m.put(&format!("data/npm/{CODEX}"), "x");
        m.put("data/npm/lib/node_modules/@openai/codex/bin/codex.js", "#!/usr/bin/env node\n");
        m.link("data/npm/bin/codex", "data/npm/lib/node_modules/@openai/codex/bin/codex.js");
        m.link("home/dev/.npm-global", "data/npm");
        let nvm = m.put(&format!("data/nvm/versions/node/v24.1.0/{CLAUDE}"), "x");
        m.link("data/nvm/versions/node/v24.1.0/bin/claude", &format!("data/nvm/versions/node/v24.1.0/{CLAUDE}"));
        m.link("home/dev/.nvm", "data/nvm");
        let set = m.put(&format!("opt/npm/{CLAUDE}"), "x");
        for how in [m.at("opt/npm"), format!("\"{}/\"", m.at("opt/npm")), "${HOME}/../../opt/npm".to_owned(), "~/../../opt/npm".to_owned()] {
            m.put("home/dev/.npmrc", &format!("//registry.example/:_authToken=decoy\nprefix = {how}\n"));
            let (known, short) = m.walked(&Table::default(), 1_000);
            assert!(knows(&known, &linked) && knows(&known, &nvm) && knows(&known, &set), "{how}");
            assert!(short.is_empty(), "{short:?}");
        }
        m.put("home/dev/.npmrc", "not-prefix=/x\nprefixes=/y\n");
        assert!(!knows(&m.walked(&Table::default(), 1_000).0, &set), "nothing leads to it");
    }

    #[test]
    fn a_home_elsewhere_is_looked_in_for_npms_libraries() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/bin/sh\ndev:x:1000:1000::/home/dev:/bin/bash\nann:x:1001:1001::/srv/ann/:/bin/bash\nodd:x:1002:1002::relative:/bin/sh\nnobody:x:65534:65534::/nonexistent:/bin/false\n";
        assert_eq!(other_homes(passwd, &["/home/dev".to_owned(), "/root".to_owned()]), ["/srv/ann"]);
        let m = Machine::new("elsewhere");
        let file = m.put(&format!("srv/ann/.npm-global/{CLAUDE}"), "x");
        m.link("srv/ann/.npm-global/bin/claude", &format!("srv/ann/.npm-global/{CLAUDE}"));
        assert!(knows(&m.walked(&Table::default(), 1_000).0, &file));
        assert!(!knows(&m.walked(&m.mounts(&m.at("srv")), 1_000).0, &file));
    }

    #[test]
    fn what_another_account_owns_or_a_share_holds_is_not_looked_in() {
        let m = Machine::new("others");
        let file = m.put(&format!("data/npm/{CLAUDE}"), "x");
        m.link("data/npm/bin/claude", &format!("data/npm/{CLAUDE}"));
        m.link("home/dev/.npm-global", "data/npm");
        let home = m.at("home/dev");
        let uid = std::fs::metadata(&file).unwrap().uid();
        let libraries = |home: &str, uid, table: &Table| libraries(home, uid, table, &Looks(Cell::new(LOOKS)));
        assert_eq!(libraries(&home, uid, &Table::default()), (vec![m.at("data/npm/lib")], vec![m.at("home/dev/.npm-global")]));
        assert!(libraries(&home, uid + 1, &Table::default()) == (vec![], vec![]) || uid == 0, "another account's");
        assert_eq!(libraries(&home, uid, &m.mounts(&m.at("data"))), (vec![], vec![]));
        assert!(!knows(&m.walked(&m.mounts(&m.at("data")), 1_000).0, &file));
    }

    /// What an account writes in its `~/.npmrc`, or links its folders to, does
    /// not hold up the start: the looks it costs are few, whatever is written.
    #[test]
    fn no_setting_and_no_links_cost_the_start_more_than_a_few_looks() {
        let m = Machine::new("looks");
        let (home, uid) = (m.at("home/dev"), std::fs::metadata(m.at("home/dev")).unwrap().uid());
        let cost = || {
            let looks = Looks(Cell::new(LOOKS));
            let found = libraries(&home, uid, &Table::default(), &looks);
            (LOOKS - looks.0.get(), found)
        };
        let set = |prefix: &str| m.put("home/dev/.npmrc", &format!("prefix={prefix}\n"));
        let up = "a/../".repeat(700);
        m.put(&format!("home/dev/a/{CLAUDE}"), "x");
        m.put("home/dev/.npmrc", "loglevel=error\n");
        let base = cost().0;
        set(&format!("~/{up}a"));
        let (looks, found) = cost();
        assert_eq!(found, (vec![m.at("home/dev/a/lib")], vec![]), "found, once, and no link of it noted");
        assert!((700..1_600).contains(&(looks - base)), "{looks}, and {base} without");
        set(&format!("~/{}a", "a/../".repeat(2_000)));
        assert!(cost().0 <= base && cost().1.0.is_empty(), "longer than a path may be");

        m.link("home/dev/through", "home/dev/a");
        set("~/a/../through");
        assert_eq!(cost().1, (vec![m.at("home/dev/a/lib")], vec![]), "nor of one with a step up in it");

        let deep = "b/".repeat(100);
        m.put(&format!("home/dev/{deep}lib/x"), "x");
        set(&format!("~/{deep}"));
        let (looks, found) = cost();
        assert_eq!(found.0, [m.at(&format!("home/dev/{deep}lib"))]);
        assert!(looks - base < 400, "{looks}, and {base} without");

        // Each command a link that is long to follow.
        m.link("home/dev/c0", "home/dev/a");
        for n in 0..30 {
            std::os::unix::fs::symlink(format!("{}c{n}", "a/../".repeat(180)), m.at(&format!("home/dev/c{}", n + 1))).unwrap();
        }
        m.link("home/dev/.npm-global", "home/dev/c30");
        m.link("home/dev/.yarn", "home/dev/c30");
        m.link("home/dev/.amp", "home/dev/c30");
        m.link("home/dev/bin", "home/dev/c30");
        assert_eq!(cost().0, LOOKS, "and stops there");
        let (_, short) = m.walked(&Table::default(), 100_000);
        assert_eq!(short, [format!("the folders the commands and npm's setting of {home} lead to")]);
    }

    /// npm's library that the developer moves into place is known by what it
    /// holds, by the daemon's own questions, though the look into it is the
    /// start's here: the daemon's goes by descriptors that Linux alone has.
    #[test]
    fn a_script_agents_library_the_developer_moves_in_is_kept() {
        use crate::notes::{FAN_CREATE, FAN_MOVED_TO, FAN_ONDIR, Object, another_program, brings_programs, is_npms_library, puts_over_a_program};
        let m = Machine::new("moved-in");
        m.put("home/dev/stage/node_modules/@google/gemini-cli/package.json", "{}");
        m.put("home/dev/stage/node_modules/@google/gemini-cli/bundle/gemini.js", "x");
        std::fs::create_dir_all(m.at("home/dev/.tools")).unwrap();
        let (mut known, lib) = (m.walked(&Table::default(), 1_000).0, m.at("home/dev/.tools/lib"));
        let refused = |known: &Known, at: &str| puts_over_a_program(FAN_CREATE, at, &known.programs(), || false, || Object::Link, || None);
        assert!(!refused(&known, &lib));
        std::fs::rename(m.at("home/dev/stage"), &lib).unwrap();
        let moved = FAN_MOVED_TO | FAN_ONDIR;
        let holds = |p: &str| policy::persist::agent_package_on_linux(p).is_some();
        let npms = is_npms_library(moved, &lib, || Some(holds(&format!("{lib}/node_modules/@google/gemini-cli/package.json"))));
        assert!(npms && brings_programs(moved, Object::Folder, &lib, npms));
        let looked = walk_places(std::slice::from_ref(&lib), 1_000, &policy::persist::marks_agent_install_on_linux, &policy::persist::holds_agent_program_on_linux, &|_, _| Ident::UNKNOWN, &mut known, &Guard::none());
        assert!(looked.complete);
        for above in [&lib, &m.at("home/dev/.tools"), &m.at("home/dev/.tools/lib/node_modules/@google")] {
            assert!(refused(&known, above), "{above}");
        }
        assert!(!refused(&known, &m.at("home/dev/stage")), "nor where it was");
        assert!(another_program(true, None, &lib));
    }

    /// One account's links and libraries leave the next its own looks.
    #[test]
    fn one_account_does_not_use_up_anothers_share() {
        let m = Machine::new("share");
        for n in 0..30 {
            m.put(&format!("home/dev/.nvm/versions/node/v{n}/{CLAUDE}"), "x");
            m.link(&format!("home/dev/.nvm/versions/node/v{n}/bin/claude"), &format!("home/dev/.nvm/versions/node/v{n}/{CLAUDE}"));
            for more in 0..20 {
                m.put(&format!("home/dev/.nvm/versions/node/v{n}/lib/node_modules/p{more}"), "");
            }
        }
        let theirs = m.put(&format!("srv/ann/.npm-global/{CLAUDE}"), "x");
        m.link("srv/ann/.npm-global/bin/claude", &format!("srv/ann/.npm-global/{CLAUDE}"));
        let (known, short) = m.walked(&Table::default(), 100);
        assert!(short.iter().any(|s| s.contains("/.nvm/")) && knows(&known, &theirs), "{short:?}");

        // Nor one library another's of the same account.
        let m = Machine::new("share-libraries");
        for (prefix, folder) in [("data/a", ".npm-global"), ("data/b", ".yarn")] {
            m.put(&format!("{prefix}/{CLAUDE}"), "x");
            m.link(&format!("{prefix}/bin/claude"), &format!("{prefix}/{CLAUDE}"));
            m.link(&format!("home/dev/{folder}"), prefix);
        }
        for more in 0..200 {
            m.put(&format!("data/a/lib/p{more}"), "");
        }
        let (known, short) = m.walked(&Table::default(), 100);
        assert_eq!(short, [m.at("data/a/lib")]);
        assert!(knows(&known, &m.at(&format!("data/b/{CLAUDE}"))));
    }

    /// A pipe's writer waits until something opens it to read, so it tells
    /// whether anything did.
    #[test]
    fn what_is_no_regular_file_is_not_so_much_as_opened() {
        let m = Machine::new("opened");
        let (pipe, file) = (m.at("home/dev/.npmrc"), m.put("home/dev/set", "prefix=/opt/npm\n"));
        let name = std::ffi::CString::new(pipe.clone()).unwrap();
        // SAFETY: mkfifo of a path of this test's own.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn({
            let pipe = pipe.clone();
            move || {
                let _opened = std::fs::OpenOptions::new().write(true).open(pipe);
                let _ = tx.send(());
            }
        });
        for _ in 0..30 {
            assert_eq!(prefix(&pipe, "/home/dev"), None);
            assert!(rx.recv_timeout(std::time::Duration::from_millis(10)).is_err(), "it was opened");
        }
        drop(File::open(&pipe).unwrap());
        writer.join().unwrap();
        assert_eq!(prefix(&file, "/home/dev").as_deref(), Some("/opt/npm"));
        assert_eq!(prefix(&m.at("home/dev"), "/home/dev"), None, "a folder");
        assert!(open(&m.at("home/dev"), 0).is_none() && open(&file, 0).is_some(), "and what was opened is looked at again");
        m.link("home/dev/link", "home/dev/set");
        assert_eq!(prefix(&m.at("home/dev/link"), "/home/dev"), None, "a link put there since");
    }

    #[test]
    fn a_look_cut_short_is_said_and_a_pipe_does_not_hold_it_up() {
        let m = Machine::new("short");
        for n in 0..20 {
            m.put(&format!("home/dev/f{n}"), "");
        }
        assert_eq!(m.walked(&Table::default(), 10).1.len(), 2);
        let pipe = std::ffi::CString::new(m.at("home/dev/.npmrc")).unwrap();
        // SAFETY: mkfifo of a path of this test's own.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        assert!(m.walked(&Table::default(), 1_000).1.is_empty());
    }
}
