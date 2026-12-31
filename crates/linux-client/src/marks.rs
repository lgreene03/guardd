//! Where credentials are: each home walked as policy's folder rules lead,
//! entering only a folder that holds protected files, and keeping each
//! protected file found with its device and inode. The walk drives both
//! the index of protected files by inode, which knows a credential by any
//! other name, and, with `--marks inodes`, the marks themselves.
//!
//! A folder is only read, never opened as a file, and fanotify reports a
//! folder's open only to a mark that asks for `FAN_ONDIR`, which none
//! here does (each mark is tested with whether the event is on a folder,
//! in `fanotify_group_event_mask` in the kernel's
//! `fs/notify/fanotify/fanotify.c`); so the walk raises no permission
//! event on a marked file system. In the VM the daemon's own events stayed
//! at none while the walk ran every few seconds. Were one raised, the
//! reader would answer it at once.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use policy::{Platform, Protected, held};

use crate::shares::Guard;

/// The most folders below a home the walk enters, those a rule gives in full
/// entered whatever their number, and how deep.
pub const MAX_FOLDERS: usize = 2_000;
pub const MAX_DEPTH: usize = 8;
/// The most links in a home whose folders above what they lead to are kept,
/// those at a name a rule gives in full besides, and how deep what one leads
/// to may lie.
pub const MAX_LINKS: usize = 256;
pub const MAX_LINK_DEPTH: usize = 32;
/// The most directory entries the walk of one of the system's folders looks
/// at in all its folders, so that a folder a root session fills cannot hold
/// the walk up. A home is not capped: a person's own folder may be as large
/// as they like.
#[cfg(not(test))]
pub const MAX_SYSTEM_ENTRIES: usize = 20_000;
#[cfg(test)]
pub const MAX_SYSTEM_ENTRIES: usize = 8_000;

/// What a walk of one home found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The folders that hold protected files, the home first: each is
    /// marked for the opens of the files directly in it.
    pub folders: Vec<String>,
    /// Each protected file: its path, its protection, and the device and
    /// inode of the file it leads to, through a link if it is one.
    pub files: Vec<(String, Protected, u64, u64)>,
    /// Those of `files` that are sockets.
    pub sockets: Vec<String>,
    /// What the walk did not look at, being on a share or leading to one.
    pub shared: Vec<String>,
    /// Each link to a folder of `folders` or a file of `files`, up to
    /// [`MAX_LINKS`].
    pub linked: Vec<Link>,
    /// Where each of `folders` that is a link, or lies below one, really is,
    /// with no link in it: empty where that is no text.
    pub elsewhere: BTreeMap<String, String>,
    /// Those of `folders` no rule gives in full, which the limit counts.
    pub counted: Vec<String>,
    /// Those of `folders` a link inside a folder protected throughout led to,
    /// where a project lies there or above: known for the files in them, but
    /// a session's own moves there are its work.
    pub projects: Vec<String>,
    /// Whether a limit ended the walk early: a folder it did not enter for
    /// want of depth or count, a link past the most kept, or entries it did
    /// not read.
    pub cut: bool,
}

/// A link to something that holds or is a credential by the link's own path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub at: String,
    /// The path of what it leads to, with no link in it.
    pub to: String,
    /// The protection of a file; none for a folder.
    pub file: Option<Protected>,
    /// Whether it is at a name a rule gives in full, which no limit counts.
    pub given: bool,
}

impl Found {
    /// What the next walk is to make room for first.
    pub fn known(&self, homes: &BTreeSet<String>) -> Known {
        Known { folders: self.counted.iter().cloned().collect(), links: self.linked.iter().filter(|l| !l.given).map(|l| l.at.clone()).collect(), homes: homes.clone() }
    }
}

/// What the last walk of a home came to, which the next makes room for first,
/// so that nothing made since keeps the walk from it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    /// [`Found::counted`].
    pub folders: BTreeSet<String>,
    /// The own path of each link of [`Found::linked`] but those at a name a
    /// rule gives in full.
    pub links: BTreeSet<String>,
    /// The homes that are walked, each by a walk of its own.
    pub homes: BTreeSet<String>,
}

/// A folder the walk is to enter.
struct Step {
    /// Its path below the home.
    rel: String,
    depth: usize,
    /// Whether it and each folder above it is one a rule gives in full.
    given: bool,
    /// The link inside a folder protected throughout that led here.
    way: Option<usize>,
    /// Where it really is, below a link.
    place: Option<String>,
}

/// The names a rule gives in full whose place in a folder one of other
/// letters has taken, since the rules fold case and a file system may not:
/// the name as the rule has it and as its program writes it always has its own.
#[derive(Default)]
struct Taken(Vec<String>);

impl Taken {
    /// Whether the folder `name` of `dir`, or the file where `file`, itself
    /// reached so where `reached`, is looked at past the walk's limits.
    fn place(&mut self, reached: bool, dir: &str, name: &str, file: bool) -> bool {
        reached && (if file { held::given_file } else { held::given })(Platform::Linux, dir, name) && self.first(name)
    }

    fn first(&mut self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        let own = held::own_letters(name);
        let first = own || !self.0.contains(&lower);
        if first && !own {
            self.0.push(lower);
        }
        first
    }
}

/// Whether a version control system keeps a work tree at `dir`.
fn project(dir: &Path, guard: &Guard) -> bool {
    [".git", ".hg", ".svn", ".jj"].iter().map(|v| dir.join(v)).any(|p| p.to_str().is_some_and(|p| guard.allows(p)) && std::fs::symlink_metadata(p).is_ok())
}

/// Walk the home at `home`, read from the disk at `disk`, which is `home`
/// itself but in tests. Links are followed, so a credential kept elsewhere
/// is known by the inode it leads to, but none to the home or a folder above
/// it, nor, from a folder protected throughout, to another home that is
/// walked: a walk of its own looks at each. The depth and count limits end
/// any loop. The folders a rule gives in full are entered whatever their
/// number, and those `known` before any other, so that no others, made in
/// thousands, keep the walk from them. However many links there are, one is
/// followed as any folder is entered, and only what is noted of links is
/// limited. Nothing on a share is looked at, nor a link that leads to one, so
/// a server that does not answer holds the walk up nowhere: they are named in
/// `shared`.
pub fn walk(home: &str, disk: &str, guard: &Guard, known: &Known) -> Found {
    let found = walk_once(home, disk, guard, known);
    let again = found.known(&known.homes);
    // What is no longer there holds no room.
    if found.cut && !(known.folders.is_subset(&again.folders) && known.links.is_subset(&again.links)) { walk_once(home, disk, guard, &again) } else { found }
}

fn walk_once(home: &str, disk: &str, guard: &Guard, known: &Known) -> Found {
    let mut found = Found::default();
    // The home itself counts.
    let (mut room, mut links) = (MAX_FOLDERS.saturating_sub(1 + known.folders.len()), MAX_LINKS.saturating_sub(known.links.len()));
    let mut todo = vec![Step { rel: String::new(), depth: 0, given: true, way: None, place: None }];
    // The large password stores, looked through last.
    let mut stores: Vec<Step> = Vec::new();
    // Whether each link of a `Step::way` led to a project.
    let mut ways: Vec<bool> = Vec::new();
    let mut by_way: Vec<(String, usize)> = Vec::new();
    // The home's own path, read once it is known to lie on no share.
    let mut own: Option<PathBuf> = None;
    let mut homes: Option<Vec<PathBuf>> = None;
    let system = policy::system::ROOTS.contains(&home);
    let (mut entries, most) = (0usize, if system { MAX_SYSTEM_ENTRIES } else { usize::MAX });
    while let Some(step) = todo.pop().or_else(|| stores.pop()) {
        let rel = &step.rel;
        let (logical, real) = (format!("{home}{rel}"), format!("{disk}{rel}"));
        if policy::holds_protected_on(Platform::Linux, &logical).is_none() {
            continue;
        }
        if !guard.allows(&real) {
            found.shared.push(real);
            continue;
        }
        let own: &Path = own.get_or_insert_with(|| std::fs::canonicalize(disk).unwrap_or_else(|_| disk.into()));
        if let Some(way) = step.way {
            ways[way] |= project(Path::new(&real), guard);
            by_way.push((logical.clone(), way));
        }
        if !step.given {
            found.counted.push(logical.clone());
        }
        found.elsewhere.extend(step.place.iter().map(|p| (logical.clone(), p.clone())));
        found.folders.push(logical.clone());
        let Ok(dir) = std::fs::read_dir(&real) else {
            continue;
        };
        // Whether everything here is protected, asked only for a link.
        let mut throughout: Option<bool> = None;
        let mut taken = Taken::default();
        for entry in dir.flatten() {
            entries += 1;
            if entries > most {
                found.cut = true;
                todo.clear();
                stores.clear();
                break;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let child = format!("{rel}/{name}");
            // Through a link: a credential folder or file kept elsewhere
            // and linked into the home is opened at the place it leads to.
            let child_real = format!("{disk}{child}");
            if !guard.allows(&child_real) {
                found.shared.push(child_real);
                continue;
            }
            let link = std::fs::symlink_metadata(&child_real).is_ok_and(|m| m.file_type().is_symlink());
            if link && guard.leads_to_share(&child_real) {
                found.shared.push(child_real);
                continue;
            }
            let Ok(meta) = std::fs::metadata(&child_real) else {
                continue;
            };
            let logical = format!("{home}{child}");
            let holds = meta.is_dir() && policy::holds_protected_on(Platform::Linux, &logical).is_some();
            let file = if meta.is_dir() { None } else { policy::protected_file_on(Platform::Linux, &logical) };
            if !holds && file.is_none() {
                continue;
            }
            let by_name = taken.place(step.given, &format!("{home}{rel}"), &name, !holds);
            // Only a folder the walk will enter is queued and counted, so
            // the many others a wide folder holds, a browser profile's
            // sites among them, cannot crowd out a store beside them.
            if holds {
                let counts = !by_name && !known.folders.contains(&logical);
                if step.depth >= MAX_DEPTH || (counts && room == 0) {
                    found.cut = true;
                    continue;
                }
                room -= usize::from(counts);
            }
            let (mut way, mut place) = (step.way, step.place.as_ref().map(|p| format!("{p}/{name}")));
            if link && !system {
                let remembered = by_name || known.links.contains(&logical);
                let noted = remembered || links > 0;
                links -= usize::from(!remembered && noted);
                let target = if holds || noted { std::fs::canonicalize(&child_real).ok() } else { None };
                if holds {
                    let Some(target) = &target else { continue };
                    if own.starts_with(target) {
                        continue;
                    }
                    if *throughout.get_or_insert_with(|| held::folder_on(Platform::Linux, &format!("{home}{rel}")).is_some_and(|f| f.all)) {
                        if homes.get_or_insert_with(|| known.homes.iter().filter(|h| guard.allows(h) && !guard.leads_to_share(h)).filter_map(|h| std::fs::canonicalize(h).ok()).collect()).contains(target) {
                            continue;
                        }
                        way = Some(ways.len());
                        ways.push(target.ancestors().take_while(|a| *a != own && a.parent().is_some()).any(|a| project(a, guard)));
                    }
                }
                let to = target.as_deref().and_then(|target| match target.strip_prefix(own) {
                    Ok(at) => at.to_str().map(|at| format!("{home}/{at}")),
                    Err(_) => target.to_str().map(str::to_owned),
                });
                place = Some(to.clone().unwrap_or_default());
                match to.filter(|to| noted && Path::new(to).components().count() <= MAX_LINK_DEPTH) {
                    Some(to) => found.linked.push(Link { at: logical.clone(), to, file, given: by_name }),
                    None => found.cut = true,
                }
            }
            if holds {
                let large = policy::LARGE_STORES.iter().any(|s| child[1..].eq_ignore_ascii_case(s));
                let queue = if large { &mut stores } else { &mut todo };
                queue.push(Step { rel: child, depth: step.depth + 1, given: by_name, way, place });
            } else if let Some(p) = file {
                if meta.file_type().is_socket() {
                    found.sockets.push(logical.clone());
                }
                found.files.push((logical, p, meta.dev(), meta.ino()));
            }
        }
    }
    found.projects = by_way.into_iter().filter(|(_, way)| ways[*way]).map(|(f, _)| f).collect();
    found.folders.sort();
    found.files.sort_by(|a, b| a.0.cmp(&b.0));
    found.linked.sort_by(|a, b| a.at.cmp(&b.at));
    found.counted.sort();
    found
}

/// How a home on a share stands once it answered, from what its first scan
/// did: under `--marks filesystem`, as the mark of its file system turns out,
/// asked only then; under `--marks inodes`, marked if the scan found a folder
/// or a file to mark and every inode mark it made was taken, `found` being its
/// files, its folders and the marks that failed, and else why not.
pub fn home_standing(marks: crate::config::Marks, filesystem: impl FnOnce() -> Result<(), String>, found: (usize, usize, usize)) -> Result<(), String> {
    use crate::config::Marks;
    match marks {
        Marks::Filesystem => filesystem(),
        Marks::Inodes => match found {
            (0, 0, _) => Err("it holds no credential and no folder to mark yet".to_owned()),
            (_, _, 0) => Ok(()),
            (_, _, failed) => Err(format!("{failed} of its inode marks could not be made")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A home on a share is marked once it answered only where a mark was
    /// made: the file system's, asked for under that setting alone; with inode
    /// marks, when the scan found something to mark and made each mark.
    #[test]
    fn a_home_on_a_share_stands_marked_only_where_a_mark_was_made() {
        use crate::config::Marks;
        let wanted = || -> Result<(), String> { panic!("the setting is inodes: no file system mark is asked") };
        assert_eq!(home_standing(Marks::Filesystem, || Ok(()), (0, 0, 0)), Ok(()), "the file system's mark, taken");
        assert_eq!(home_standing(Marks::Filesystem, || Err("no".into()), (5, 2, 0)), Err("no".to_owned()), "the file system's mark, refused, whatever the scan found");
        assert_eq!(home_standing(Marks::Inodes, wanted, (3, 2, 0)), Ok(()));
        assert_eq!(home_standing(Marks::Inodes, wanted, (0, 1, 0)), Ok(()), "a home folder marked for its own files");
        assert_eq!(home_standing(Marks::Inodes, wanted, (3, 2, 1)), Err("1 of its inode marks could not be made".to_owned()));
        assert_eq!(home_standing(Marks::Inodes, wanted, (0, 0, 0)), Err("it holds no credential and no folder to mark yet".to_owned()), "nothing was marked");
        assert_eq!(home_standing(Marks::Inodes, wanted, (0, 0, 4)), Err("it holds no credential and no folder to mark yet".to_owned()));
        assert_eq!(home_standing(Marks::Inodes, wanted, (1, 0, 9)), Err("9 of its inode marks could not be made".to_owned()));
    }

    /// A home with decoys, under a scratch folder.
    fn home() -> (std::path::PathBuf, String) {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in [".ssh", ".aws/sso/cache", ".config/gh", ".cargo/registry/src", "project/.aws", ".local/share/opencode", "elsewhere/kube"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        for file in [
            ".ssh/id_ed25519",
            ".ssh/id_ed25519.pub",
            ".ssh/known_hosts",
            ".ssh/known_hosts.AbCdEf1234",
            ".aws/credentials",
            ".aws/sso/cache/token.json",
            ".config/gh/hosts.yml",
            ".config/gh/config.yml",
            ".npmrc",
            ".bashrc",
            ".cargo/credentials.toml",
            ".cargo/registry/src/lib.rs",
            "project/.aws/credentials",
            ".local/share/opencode/auth.json",
            "elsewhere/kube/config",
        ] {
            std::fs::write(base.join(file), "decoy, not a credential\n").unwrap();
        }
        std::os::unix::fs::symlink(base.join(".aws/credentials"), base.join(".git-credentials")).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere/kube"), base.join(".kube")).unwrap();
        let disk = base.to_str().unwrap().to_owned();
        (base, disk)
    }

    #[test]
    fn the_walk_enters_only_folders_that_hold_credentials_and_keeps_each_credential() {
        let (base, disk) = home();
        let found = walk("/home/dev", &disk, &Guard::none(), &Known::default());
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(
            files,
            vec![
                "/home/dev/.aws/credentials",
                "/home/dev/.aws/sso/cache/token.json",
                "/home/dev/.cargo/credentials.toml",
                "/home/dev/.config/gh/hosts.yml",
                "/home/dev/.git-credentials",
                "/home/dev/.kube/config",
                "/home/dev/.local/share/opencode/auth.json",
                "/home/dev/.npmrc",
                "/home/dev/.ssh/id_ed25519",
                "/home/dev/.ssh/known_hosts.AbCdEf1234",
            ]
        );
        assert_eq!(
            found.folders,
            vec![
                "/home/dev",
                "/home/dev/.aws",
                "/home/dev/.aws/sso",
                "/home/dev/.aws/sso/cache",
                "/home/dev/.cargo",
                "/home/dev/.config",
                "/home/dev/.config/gh",
                "/home/dev/.kube",
                "/home/dev/.local",
                "/home/dev/.local/share",
                "/home/dev/.local/share/opencode",
                "/home/dev/.ssh",
            ]
        );
        // A link to a credential is kept by the file it leads to.
        let by = |p: &str| found.files.iter().find(|f| f.0 == p).map(|f| (f.2, f.3)).unwrap();
        assert_eq!(by("/home/dev/.git-credentials"), by("/home/dev/.aws/credentials"));
        let kube = std::fs::metadata(base.join("elsewhere/kube/config")).unwrap();
        assert_eq!(by("/home/dev/.kube/config"), (kube.dev(), kube.ino()));
        let meta = std::fs::metadata(base.join(".npmrc")).unwrap();
        assert_eq!(by("/home/dev/.npmrc"), (meta.dev(), meta.ino()));
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A session makes and moves the sockets of its own connections in
    /// `~/.ssh`, so they are told apart from the keys there.
    #[test]
    fn the_walk_says_which_of_the_files_are_sockets() {
        let base = std::env::temp_dir().join(format!("gws{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join(".ssh")).unwrap();
        std::fs::write(base.join(".ssh/id_rsa"), "decoy, not a credential\n").unwrap();
        let _bound = std::os::unix::net::UnixListener::bind(base.join(".ssh/mux")).unwrap();
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        assert_eq!(found.files.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), vec!["/home/dev/.ssh/id_rsa", "/home/dev/.ssh/mux"]);
        assert_eq!(found.sockets, vec!["/home/dev/.ssh/mux"]);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A folder that a share holds is not entered, and a link that leads to
    /// one is not followed: what they hold is not found, and they are named
    /// in what the walk did not look at, while the rest is found as before.
    #[test]
    fn the_walk_looks_at_nothing_on_a_share_nor_at_what_a_link_leads_to_there() {
        let (base, disk) = home();
        // The table names real paths, as a mount table does.
        let disk = std::fs::canonicalize(&disk).unwrap().to_str().unwrap().to_owned();
        let table = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {disk}/.config rw - nfs4 n:/ rw\n26 24 0:41 / {disk}/elsewhere rw - cifs //w/s rw\n");
        let guard = Guard::of(crate::shares::Table::from_bytes(table.as_bytes()));
        let found = walk("/home/dev", &disk, &guard, &Known::default());
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert!(files.contains(&"/home/dev/.aws/credentials") && files.contains(&"/home/dev/.ssh/id_ed25519"), "the local ones are found: {files:?}");
        assert!(!files.iter().any(|f| f.contains("/.config/") || f.contains("/.kube/")), "nothing of a share's, nor through a link to it: {files:?}");
        assert!(found.shared.contains(&format!("{disk}/.config")) && found.shared.contains(&format!("{disk}/.kube")), "named: {:?}", found.shared);
        assert!(found.folders.iter().all(|f| !f.contains("/.config") && !f.contains("/.kube")), "{:?}", found.folders);
        // A home that is itself a share's is not entered at all.
        let whole = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {disk} rw - nfs4 n:/ rw\n");
        let found = walk("/home/dev", &disk, &Guard::of(crate::shares::Table::from_bytes(whole.as_bytes())), &Known::default());
        assert_eq!((found.folders.len(), found.files.len(), found.shared), (0, 0, vec![disk.clone()]), "nothing of it is looked at");
        // A file that a share is mounted on is not looked at, nor taken for a credential.
        let file = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {disk}/.npmrc rw - nfs4 n:/f rw\n");
        let found = walk("/home/dev", &disk, &Guard::of(crate::shares::Table::from_bytes(file.as_bytes())), &Known::default());
        assert!(found.files.iter().all(|f| f.0 != "/home/dev/.npmrc") && found.shared == [format!("{disk}/.npmrc")], "{:?} {:?}", found.files, found.shared);
        assert!(found.files.iter().any(|f| f.0 == "/home/dev/.aws/credentials"), "the rest is found");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_missing_home_finds_only_itself() {
        let found = walk("/home/nobody", "/nonexistent/guardd-linux-walk", &Guard::none(), &Known::default());
        assert_eq!(found, Found { folders: vec!["/home/nobody".into()], ..Found::default() });
    }

    /// A wallet extension's storage in a Chromium profile and an
    /// extension's in a Firefox profile are found, and the walk enters only
    /// the folders that lead to them, not a profile's caches or another
    /// site's storage.
    #[test]
    fn the_walk_finds_extension_storage_and_enters_only_its_way() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-ext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let wallet = ".config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn";
        let gecko = ".mozilla/firefox/abc.default/storage/default/moz-extension+++0b6c1a2e";
        for dir in [wallet, gecko, ".config/google-chrome/Default/Cache", ".mozilla/firefox/abc.default/storage/default/https+++example.com"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        for file in [format!("{wallet}/000003.log"), format!("{gecko}/data.sqlite"), ".config/google-chrome/Default/Cache/x".to_owned()] {
            std::fs::write(base.join(file), "decoy\n").unwrap();
        }
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(files, [format!("/home/dev/{wallet}/000003.log"), format!("/home/dev/{gecko}/data.sqlite")]);
        assert!(found.folders.iter().all(|f| !f.ends_with("/Cache") && !f.ends_with("example.com")), "{:?}", found.folders);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A profile's thousands of site folders beside its
    /// extensions' stores, more than the walk's folder budget, crowd none
    /// of the stores out, since only folders the walk enters are counted.
    #[test]
    fn many_site_folders_crowd_out_no_extension_store() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-sites-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let default = base.join(".mozilla/firefox/abc.default/storage/default");
        for n in 0..MAX_FOLDERS + 100 {
            std::fs::create_dir_all(default.join(format!("https+++site-{n}.example"))).unwrap();
        }
        for n in 0..20 {
            let store = default.join(format!("moz-extension+++{n:08}"));
            std::fs::create_dir_all(&store).unwrap();
            std::fs::write(store.join("data.sqlite"), "decoy\n").unwrap();
        }
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        assert_eq!(found.files.len(), 20, "every store found");
        assert!(found.folders.len() < 40, "{}", found.folders.len());
        assert!(!found.cut, "a home's walk is cut by no entry count");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A password store of more folders than the walk may enter costs the
    /// folders of other places nothing: it is looked through last.
    #[test]
    fn a_large_password_store_crowds_out_no_other_place() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-large-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for n in 0..MAX_FOLDERS + 100 {
            std::fs::create_dir_all(base.join(format!(".password-store/site-{n}"))).unwrap();
        }
        let keys = [".aws/sso/cache/token.json", ".ssh/work/id_ed25519", ".config/gcloud/legacy_credentials/a/adc.json"];
        for f in keys {
            std::fs::create_dir_all(base.join(f).parent().unwrap()).unwrap();
            std::fs::write(base.join(f), "decoy\n").unwrap();
        }
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(found.cut, "the store is past the limit");
        for f in keys {
            assert!(found.files.iter().any(|x| x.0 == format!("/home/dev/{f}")), "{f}");
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A home made of `folders` and `files`, each link's path before the one
    /// it leads to, below a scratch folder of its own.
    fn made(name: &str, folders: &[&str], files: &[&str], links: &[(&str, &str)]) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let base = { std::fs::create_dir_all(base.join("h/dev")).unwrap(); base.canonicalize().unwrap() };
        let home = base.join("h/dev");
        for d in folders {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in files {
            std::fs::create_dir_all(home.join(f).parent().unwrap()).unwrap();
            std::fs::write(home.join(f), "decoy\n").unwrap();
        }
        for (at, to) in links {
            std::fs::create_dir_all(home.join(at).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(home.join(to), home.join(at)).unwrap();
        }
        base
    }

    fn walked(base: &std::path::Path) -> Found {
        walk("/home/dev", base.join("h/dev").to_str().unwrap(), &Guard::none(), &Known::default())
    }

    /// A linked folder or file of credentials is given by its own path in
    /// the home too, through a link that leads to a link as well; one kept
    /// outside the home only as the link has it.
    #[test]
    fn what_a_link_leads_to_is_given_by_its_own_place() {
        let links = [(".aws", "dot/files/aws"), (".npmrc", "dot/npmrc"), (".netrc", "dot/again"), ("dot/again", "dot/netrc"), (".azure", "../out/azure"), (".config/nvim", "dot/nvim"), (".bashrc", "dot/bashrc")];
        let base = made("linked", &["../out/azure", "dot/nvim"], &["dot/files/aws/credentials", "dot/npmrc", "dot/netrc", "dot/bashrc", "../out/azure/msal_token_cache.json"], &links);
        let found = walked(&base);
        let out = base.join("h/out/azure");
        let linked: Vec<(&str, &str, Option<&str>)> = found.linked.iter().map(|l| (&l.at["/home/dev/".len()..], l.to.as_str(), l.file.map(|f| f.rule))).collect();
        let want = [(".aws", "/home/dev/dot/files/aws", None), (".azure", out.to_str().unwrap(), None), (".netrc", "/home/dev/dot/netrc", Some("R-009")), (".npmrc", "/home/dev/dot/npmrc", Some("R-003"))];
        assert_eq!(linked, want);
        for folder in ["/home/dev/.aws", "/home/dev/.azure"] {
            assert!(found.folders.iter().any(|f| f == folder), "{folder}: {:?}", found.folders);
        }
        assert!(found.projects.is_empty() && !found.cut);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A link to the home, to a folder above it, or, from a folder protected
    /// throughout, to another's home is not followed; one from there to a
    /// project, into one, or to a folder that holds one is, and is said to
    /// lead to a project; the same project a credential folder's own link
    /// leads to is that credential folder.
    #[test]
    fn a_link_out_of_a_protected_folder_takes_no_home_and_no_project() {
        let links = [
            (".aws/me", "."), (".aws/up", ".."), (".aws/other", "../other"), (".aws/root", "/"), (".kube", "."),
            (".password-store/team", "work/team"), (".password-store/part", "work/team/part"), (".password-store/all", "work"), (".password-store/kept", "plain/kept"),
            (".aws/dot", "dot/aws"), (".config/gh", "work/team"),
        ];
        let files = [".aws/credentials", ".password-store/a.gpg", ".password-store/.git/HEAD", "work/team/.git/HEAD", "work/team/part/b.gpg", "work/notes/c", "plain/kept/d.gpg", "dot/.git/HEAD", "dot/aws/token", "../other/.aws/credentials"];
        let base = made("away", &[], &files, &links);
        let walk = |homes: &[&str]| {
            let homes = homes.iter().map(|h| base.join(h).to_str().unwrap().to_owned()).collect();
            super::walk("/home/dev", base.join("h/dev").to_str().unwrap(), &Guard::none(), &Known { homes, ..Known::default() })
        };
        let found = walk(&["h/dev", "h/other"]);
        let has = |list: &[String], rel: &str| list.iter().any(|f| *f == format!("/home/dev/{rel}"));
        for rel in [".aws/me", ".aws/up", ".aws/other", ".aws/root", ".kube"] {
            assert!(!has(&found.folders, rel), "{rel}: {:?}", found.folders);
        }
        for (rel, project) in [
            (".password-store/team", true), (".password-store/team/part", true), (".password-store/part", true), (".password-store/all", true), (".password-store/all/notes", true),
            (".password-store/kept", false), (".aws/dot", true), (".config/gh", false), (".aws", false), (".password-store", false),
        ] {
            assert!(has(&found.folders, rel), "{rel}: {:?}", found.folders);
            assert_eq!(has(&found.projects, rel), project, "{rel}");
        }
        assert!(found.files.iter().any(|f| f.0 == "/home/dev/.password-store/part/b.gpg"), "its files are known still");
        assert!(has(&walk(&["h/dev"]).folders, ".aws/other"), "a home no walk looks at");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_name_of_other_letters_takes_one_place_beside_the_rules_own() {
        let mut t = Taken::default();
        let took = |t: &mut Taken, names: &[&str]| names.iter().map(|n| t.first(n)).collect::<Vec<_>>();
        assert_eq!(took(&mut t, &["MAILDIR", "Maildir", "mailDir", "maildir", ".AWS", ".aws", ".Aws", "Slack"]), [true, true, false, true, true, true, false, true]);
        let mut t = Taken::default();
        assert_eq!(took(&mut t, &["Maildir", "MAILDIR", "MailDir"]), [true, true, false], "the program's own way of writing it takes no other's place");
        let mut t = Taken::default();
        let places = [(true, ".aws"), (true, ".AWS"), (true, ".Aws"), (true, "work"), (false, ".kube")].map(|(reached, n)| t.place(reached, "/home/dev", n, false));
        assert!(t.place(true, "/home/dev", ".npmrc", true) && !t.place(true, "/home/dev", "notes", true));
        assert_eq!(places, [true, true, false, false, false]);
    }

    /// Folders made by the thousand, in every place that takes any name,
    /// keep the walk from none of the folders the rules give in full.
    #[test]
    fn folders_made_in_thousands_crowd_out_none_a_rule_gives_in_full() {
        let given = [".aws/credentials", ".config/gh/hosts.yml", ".config/gcloud/credentials.db", ".local/share/keyrings/login.keyring", ".mozilla/firefox/profiles.ini", ".password-store/a.gpg", ".docker/config.json", ".gnupg/private-keys-v1.d/A.key"];
        let base = made("filled", &[], &given, &[]);
        for n in 0..MAX_FOLDERS / 2 + 100 {
            for within in [".ssh", ".aws", ".config/google-chrome", "Maildir"] {
                std::fs::create_dir_all(base.join(format!("h/dev/{within}/made-{n}"))).unwrap();
            }
        }
        let found = walked(&base);
        assert!(found.cut, "the rest is past the limit, and said so");
        for f in given {
            let folder = format!("/home/dev/{}", f.rsplit_once('/').unwrap().0);
            assert!(found.folders.contains(&folder), "{folder}");
        }
        assert!(found.folders.len() < MAX_FOLDERS + 200, "{}", found.folders.len());
        std::fs::remove_dir_all(base).unwrap();
    }

    /// Folders the walk before entered are entered first, however many are
    /// made beside them, and no walk enters more for that.
    #[test]
    fn the_folders_known_are_entered_before_any_made_since() {
        let real: Vec<String> = (0..40).map(|n| format!(".ssh/real-{n}/key")).collect();
        let base = made("known", &[], &real.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let first = walked(&base);
        assert_eq!((first.counted.len(), first.cut), (40, false));
        for n in 0..2 * MAX_FOLDERS {
            std::fs::create_dir_all(base.join(format!("h/dev/.ssh/made-{n}"))).unwrap();
        }
        let mut known = Known { folders: first.counted.iter().cloned().collect(), ..Known::default() };
        for _ in 0..3 {
            let found = walk("/home/dev", base.join("h/dev").to_str().unwrap(), &Guard::none(), &known);
            assert!(first.counted.iter().all(|f| found.counted.contains(f)), "each folder that was there");
            assert_eq!((found.counted.len(), found.cut), (MAX_FOLDERS - 1, true));
            known.folders = found.counted.into_iter().collect();
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// However many links a home holds, each folder one leads to is entered
    /// and each file one leads to known by its inode; only what is noted of
    /// links is limited, which is said, and never one at a name a rule gives
    /// in full or one known before that is still there.
    #[test]
    fn the_links_noted_are_bounded_and_the_links_followed_are_not() {
        let made_links: Vec<(String, String)> = (0..MAX_LINKS + 40).map(|n| (format!(".ssh/made-{n}"), if n % 2 == 0 { "dot/plain".into() } else { "dot/tree".into() })).collect();
        let links: Vec<(&str, &str)> = made_links.iter().map(|(a, b)| (a.as_str(), b.as_str())).chain([(".npmrc", "dot/npmrc"), (".kube", "dot/kube"), (".ssh/real", "dot/key"), (".azure", "deep")]).collect();
        let deep = "deep/".to_owned() + &"d/".repeat(MAX_LINK_DEPTH);
        let base = made("links", &["dot/tree", "dot/kube", &deep], &["dot/plain", "dot/npmrc", "dot/key"], &links);
        let real = || BTreeSet::from(["/home/dev/.ssh/real".to_owned()]);
        let gone = (0..MAX_LINKS).map(|n| format!("/home/dev/gone-{n}")).chain(real()).collect();
        for known in [Known { links: real(), ..Known::default() }, Known { links: gone, ..Known::default() }] {
            let found = walk("/home/dev", base.join("h/dev").to_str().unwrap(), &Guard::none(), &known);
            assert!(found.cut);
            assert_eq!(found.linked.len(), MAX_LINKS + 3, "with {} known", known.links.len());
            for (at, given) in [(".npmrc", true), (".kube", true), (".azure", true), (".ssh/real", false)] {
                assert!(found.linked.iter().any(|l| l.at == format!("/home/dev/{at}") && l.given == given), "{at}");
            }
            let trees = found.folders.iter().filter(|f| f.contains("made-")).count();
            assert_eq!((trees, found.files.iter().filter(|f| f.0.contains("made-")).count()), (MAX_LINKS / 2 + 20, MAX_LINKS / 2 + 20));
        }
        std::fs::remove_file(base.join("h/dev/.azure")).unwrap();
        std::os::unix::fs::symlink(base.join("h/dev").join(&deep), base.join("h/dev/.azure")).unwrap();
        for n in 0..MAX_LINKS + 40 {
            std::fs::remove_file(base.join(format!("h/dev/.ssh/made-{n}"))).unwrap();
        }
        let found = walked(&base);
        assert!(found.cut && !found.linked.iter().any(|l| l.at.ends_with(".azure")) && found.folders.iter().any(|f| f.ends_with(".azure")), "one that leads too deep");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A store linked in after more links than are noted is walked, at the
    /// first walk and at the next, and so is each once those links are gone;
    /// the folders and links that are gone hold no room from one made since.
    #[test]
    fn a_store_linked_in_after_a_flood_of_links_is_walked() {
        let base = made("flooded", &["dot/tree"], &[".password-store/a.gpg", "stores/team/deep/b.gpg", ".ssh/id_work"], &[]);
        let home = base.join("h/dev");
        let link = |to: &str, at: &str| std::os::unix::fs::symlink(home.join(to), home.join(at)).unwrap();
        for n in 0..MAX_LINKS + 40 {
            link("dot/tree", &format!(".ssh/made-{n}"));
        }
        let walk = |known: &Known| super::walk("/home/dev", home.to_str().unwrap(), &Guard::none(), known);
        let has = |found: &Found| found.files.iter().any(|f| f.0 == "/home/dev/.password-store/team/deep/b.gpg") && found.folders.iter().any(|f| f == "/home/dev/.password-store/team/deep");
        let before = walk(&Known::default()).known(&BTreeSet::new());
        assert_eq!(before.links.len(), MAX_LINKS);
        link("stores/team", ".password-store/team");
        assert!(has(&walk(&before)), "linked after the flood");
        assert!(has(&walk(&Known::default())), "the daemon's first walk");
        for n in 0..MAX_LINKS + 40 {
            std::fs::remove_file(home.join(format!(".ssh/made-{n}"))).unwrap();
        }
        let found = walk(&before);
        assert!(has(&found) && !found.cut && found.linked.iter().any(|l| l.at.ends_with("/.password-store/team")), "the flood gone, at the next walk");
        for n in 0..MAX_FOLDERS {
            std::fs::create_dir_all(home.join(format!(".ssh/made-{n}"))).unwrap();
        }
        let before = walk(&before).known(&BTreeSet::new());
        for n in 0..MAX_FOLDERS {
            std::fs::remove_dir(home.join(format!(".ssh/made-{n}"))).unwrap();
        }
        std::fs::create_dir_all(home.join(".password-store/new")).unwrap();
        let found = walk(&before);
        assert!(!found.cut && found.folders.iter().any(|f| f == "/home/dev/.password-store/new"), "folders gone, at the next walk");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// GnuPG's private keys, a `pass` store and the Bitwarden command-line
    /// tool's data are found with their inodes, GnuPG's public files are
    /// not, and the walk enters none of a `pass` store's git history.
    #[test]
    fn the_walk_finds_gnupg_pass_and_bitwarden_cli_and_skips_the_stores_git_history() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in [".gnupg/private-keys-v1.d", ".gnupg/openpgp-revocs.d", ".password-store/email", ".password-store/.git/objects/ab", ".config/Bitwarden CLI"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let keys = [
            ".gnupg/private-keys-v1.d/0123.key",
            ".gnupg/secring.gpg",
            ".password-store/.gpg-id",
            ".password-store/email/work.gpg",
            ".config/Bitwarden CLI/data.json",
        ];
        let others = [".gnupg/trustdb.gpg", ".gnupg/pubring.kbx", ".gnupg/gpg-agent.conf", ".gnupg/openpgp-revocs.d/a.rev", ".password-store/.git/objects/ab/cdef"];
        for file in keys.iter().chain(&others) {
            std::fs::write(base.join(file), "decoy, not a credential\n").unwrap();
        }
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        let mut want: Vec<String> = keys.iter().map(|k| format!("/home/dev/{k}")).collect();
        // The files directly in the store's git folder are found only if
        // it is entered: it is not, so its objects are known by name alone.
        want.sort();
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(files, want.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(found.files.iter().all(|f| f.1 == policy::PASSWORD_STORE));
        assert!(found.folders.iter().all(|f| !f.contains("/.git") && !f.contains("openpgp-revocs")), "{:?}", found.folders);
        for folder in ["/home/dev/.gnupg", "/home/dev/.gnupg/private-keys-v1.d", "/home/dev/.password-store", "/home/dev/.password-store/email", "/home/dev/.config/Bitwarden CLI"] {
            assert!(found.folders.iter().any(|f| f == folder), "{folder} in {:?}", found.folders);
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A Maildir holds mail in numbers: the walk lists the Maildir's own
    /// folder and the files directly in it, and enters neither `cur`, `new`,
    /// nor a subfolder of one, however many files they hold, so a mailbox
    /// holds the walk up for no longer than its top folder; and a Thunderbird
    /// profile's `ImapMail` is entered but not the account folders below it.
    /// Each file there is refused by its name, which needs no entry.
    #[test]
    fn the_walk_lists_a_maildirs_root_and_enters_none_of_its_mail() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-mail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in ["Maildir/cur", "Maildir/new", "Maildir/tmp", "Maildir/.Sent/cur", ".thunderbird/abc.default/ImapMail/imap.example.org", ".thunderbird/abc.default/Mail/Local Folders", ".thunderbird/abc.default/extensions"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        for n in 0..3_000 {
            std::fs::write(base.join(format!("Maildir/cur/{n}.msg")), "decoy\n").unwrap();
            std::fs::write(base.join(format!("Maildir/new/{n}.msg")), "decoy\n").unwrap();
        }
        let roots = ["Maildir/dovecot-uidlist", ".thunderbird/abc.default/logins.json", ".thunderbird/abc.default/key4.db", ".msmtprc"];
        let deeper = ["Maildir/.Sent/cur/1.msg", ".thunderbird/abc.default/ImapMail/imap.example.org/INBOX", ".thunderbird/abc.default/Mail/Local Folders/Inbox", ".thunderbird/abc.default/prefs.js"];
        for file in roots.iter().chain(&deeper) {
            std::fs::write(base.join(file), "decoy\n").unwrap();
        }
        let started = std::time::Instant::now();
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        let mut want: Vec<String> = roots.iter().map(|r| format!("/home/dev/{r}")).collect();
        want.sort();
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(files, want.iter().map(String::as_str).collect::<Vec<_>>(), "no file of the mail itself is found: they are known by name");
        assert!(found.files.iter().all(|f| f.1 == policy::records::MAIL));
        let want_folders = [
            "/home/dev",
            "/home/dev/.thunderbird",
            "/home/dev/.thunderbird/abc.default",
            "/home/dev/.thunderbird/abc.default/ImapMail",
            "/home/dev/.thunderbird/abc.default/Mail",
            "/home/dev/Maildir",
        ];
        assert_eq!(found.folders, want_folders);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// The tools' logins and the NSS private keys are found with their
    /// inodes, the certificates beside the keys are not, and the walk enters
    /// neither a tool's programs and plugins nor any other folder of a home.
    #[test]
    fn the_walk_finds_tool_logins_and_nss_keys_and_enters_no_program_folder() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in [".pulumi/bin", ".pulumi/plugins", ".config/doctl", ".config/glab-cli", ".pki/nssdb", ".local/share/pki/nssdb", ".bluemix"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let logins = [
            ".pulumi/credentials.json",
            ".config/doctl/config.yaml",
            ".config/glab-cli/config.yml",
            ".config/hub",
            ".bluemix/config.json",
            ".terraformrc",
            ".pki/nssdb/key4.db",
            ".local/share/pki/nssdb/key3.db",
        ];
        let others = [".pulumi/bin/pulumi", ".pulumi/plugins/x", ".config/doctl/other", ".pki/nssdb/cert9.db", ".pki/nssdb/pkcs11.txt", ".local/share/pki/nssdb/cert9.db"];
        for file in logins.iter().chain(&others) {
            std::fs::write(base.join(file), "decoy, not a credential\n").unwrap();
        }
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        let mut want: Vec<String> = logins.iter().map(|k| format!("/home/dev/{k}")).collect();
        want.sort();
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(files, want.iter().map(String::as_str).collect::<Vec<_>>());
        let rule = |p: &str| found.files.iter().find(|f| f.0 == p).map(|f| f.1.rule).unwrap();
        assert_eq!((rule("/home/dev/.pulumi/credentials.json"), rule("/home/dev/.terraformrc"), rule("/home/dev/.pki/nssdb/key4.db")), ("R-015", "R-015", "R-020"));
        assert!(found.folders.iter().all(|f| !f.contains("/.pulumi/")), "{:?}", found.folders);
        for folder in ["/home/dev/.pulumi", "/home/dev/.config/doctl", "/home/dev/.pki", "/home/dev/.pki/nssdb", "/home/dev/.local/share/pki/nssdb"] {
            assert!(found.folders.iter().any(|f| f == folder), "{folder} in {:?}", found.folders);
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A Chromium profile's and a Firefox profile's stores, in the home, in
    /// a snap and in a Flatpak, are found with their inodes, the folders
    /// that hold them are entered, and no cache, session or other folder
    /// of a profile is.
    #[test]
    fn the_walk_finds_browser_stores_and_enters_no_cache() {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-browsers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let chrome = ".config/google-chrome/Default";
        let snap = "snap/chromium/common/chromium/Default";
        let flatpak = ".var/app/org.mozilla.firefox/.mozilla/firefox/abc.default";
        let gecko = ".mozilla/firefox/abc.default";
        for dir in [
            format!("{chrome}/Network"),
            format!("{chrome}/Cache"),
            format!("{chrome}/Code Cache"),
            format!("{chrome}/Service Worker/CacheStorage"),
            format!("{snap}/Network"),
            format!("{snap}/Cache"),
            format!("{gecko}/cache2"),
            format!("{flatpak}/cache2"),
            "snap/other/current/data".to_owned(),
            ".var/app/org.example.App/data".to_owned(),
        ] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let stores = [
            format!("{chrome}/Cookies"),
            format!("{chrome}/Login Data"),
            format!("{chrome}/Web Data"),
            format!("{chrome}/Network/Cookies"),
            format!("{snap}/Network/Cookies"),
            format!("{gecko}/cookies.sqlite"),
            format!("{gecko}/key4.db"),
            format!("{gecko}/logins.json"),
            format!("{flatpak}/cookies.sqlite"),
        ];
        let others = [
            format!("{chrome}/Preferences"),
            format!("{chrome}/Cache/Cookies"),
            format!("{chrome}/Code Cache/data_0"),
            format!("{chrome}/Service Worker/CacheStorage/Cookies"),
            format!("{snap}/Cache/Cookies"),
            format!("{gecko}/places.sqlite"),
            format!("{gecko}/cache2/Cookies"),
            "snap/other/current/data/Cookies".to_owned(),
            ".var/app/org.example.App/data/cookies.sqlite".to_owned(),
        ];
        for file in stores.iter().chain(&others) {
            std::fs::write(base.join(file), "decoy, not a credential\n").unwrap();
        }
        let found = walk("/home/dev", base.to_str().unwrap(), &Guard::none(), &Known::default());
        let mut want: Vec<String> = stores.iter().map(|s| format!("/home/dev/{s}")).collect();
        want.sort();
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(files, want.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(found.files.iter().all(|f| f.1 == policy::BROWSER));
        let meta = std::fs::metadata(base.join(format!("{chrome}/Network/Cookies"))).unwrap();
        let cookies = found.files.iter().find(|f| f.0.ends_with("Default/Network/Cookies") && f.0.contains(".config")).unwrap();
        assert_eq!((cookies.2, cookies.3), (meta.dev(), meta.ino()));
        for folder in [format!("/home/dev/{chrome}/Network"), format!("/home/dev/{snap}/Network"), format!("/home/dev/{gecko}"), format!("/home/dev/{flatpak}")] {
            assert!(found.folders.contains(&folder), "{folder} in {:?}", found.folders);
        }
        for folder in &found.folders {
            assert!(
                !["Cache", "Code Cache", "Service Worker", "cache2", "data"].iter().any(|n| folder.contains(&format!("/{n}"))),
                "{folder} entered"
            );
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!("guardd-linux-walk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    /// `/etc` read from a decoy: each system secret is found with its
    /// inode, a link to one by the file it leads to, and neither a public
    /// key, the password list, a certificate store nor the folders that
    /// hold none is entered or listed.
    #[test]
    fn the_walk_of_the_systems_etc_finds_each_secret_and_enters_only_the_folders_that_hold_one() {
        let base = scratch("etc");
        for dir in ["ssh", "kubernetes/pki", "kubernetes/manifests", "ssl/private", "ssl/certs", "apt"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        for file in [
            "shadow",
            "passwd",
            "krb5.keytab",
            "ssh/ssh_host_ed25519_key",
            "ssh/ssh_host_ed25519_key.pub",
            "ssh/sshd_config",
            "kubernetes/pki/ca.key",
            "kubernetes/manifests/kube-apiserver.yaml",
            "ssl/private/site.key",
            "ssl/certs/ca.pem",
            "apt/sources.list",
        ] {
            std::fs::write(base.join(file), "decoy, not a secret\n").unwrap();
        }
        std::os::unix::fs::symlink(base.join("ssl/private/site.key"), base.join("ssh/ssh_host_rsa_key")).unwrap();
        let disk = base.to_str().unwrap();
        let found = walk("/etc", disk, &Guard::none(), &Known::default());
        let files: Vec<&str> = found.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(
            files,
            [
                "/etc/krb5.keytab",
                "/etc/kubernetes/pki/ca.key",
                "/etc/shadow",
                "/etc/ssh/ssh_host_ed25519_key",
                "/etc/ssh/ssh_host_rsa_key",
                "/etc/ssl/private/site.key",
            ]
        );
        assert_eq!(found.folders, ["/etc", "/etc/kubernetes", "/etc/kubernetes/pki", "/etc/ssh", "/etc/ssl", "/etc/ssl/private"]);
        let by = |p: &str| found.files.iter().find(|f| f.0 == p).map(|f| (f.1, f.2, f.3)).unwrap();
        assert_eq!(by("/etc/shadow").0, policy::system::SYSTEM_ACCOUNTS);
        assert_eq!(by("/etc/krb5.keytab").0, policy::system::SYSTEM_KEYS);
        assert_eq!(by("/etc/ssh/ssh_host_rsa_key"), by("/etc/ssl/private/site.key"), "a link is known by the file it leads to");
        assert!(!found.cut);
        // A hard link made after, at a name no table gives, is found by its
        // inode through the walk of the folder it was put in.
        std::fs::hard_link(base.join("shadow"), base.join("ssh/ssh_host_x_key")).unwrap();
        let again = walk("/etc", disk, &Guard::none(), &Known::default());
        let shadow = std::fs::metadata(base.join("shadow")).unwrap();
        assert!(again.files.iter().any(|f| f.0 == "/etc/ssh/ssh_host_x_key" && (f.2, f.3) == (shadow.dev(), shadow.ino())));
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A decoy tree of 3,000 folders under a store that holds nothing but
    /// secrets stops at the folder bound and says it was cut; a tree deeper
    /// than the depth bound does too; neither enters more than it counts.
    #[test]
    fn a_system_root_with_more_folders_than_the_bound_is_cut_and_says_so() {
        let wide = scratch("wide");
        for n in 0..3_000 {
            std::fs::create_dir_all(wide.join(format!("member/d{n}"))).unwrap();
            std::fs::write(wide.join(format!("member/d{n}/f")), "decoy\n").unwrap();
        }
        let found = walk("/var/lib/etcd", wide.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(found.cut, "the bound was hit");
        assert!(found.folders.len() <= MAX_FOLDERS, "{}", found.folders.len());
        assert!(!found.files.is_empty());
        std::fs::remove_dir_all(wide).unwrap();
        let deep = scratch("deep");
        let mut at = deep.clone();
        for n in 0..MAX_DEPTH + 3 {
            at = at.join(format!("l{n}"));
        }
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("f"), "decoy\n").unwrap();
        let found = walk("/var/lib/etcd", deep.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(found.cut, "the depth bound was hit");
        assert_eq!(found.folders.len(), MAX_DEPTH + 1, "the root and each level down to the bound");
        assert!(found.files.is_empty());
        std::fs::remove_dir_all(deep).unwrap();
        let shallow = scratch("shallow");
        std::fs::create_dir_all(shallow.join("member/snap")).unwrap();
        std::fs::write(shallow.join("member/snap/db"), "decoy\n").unwrap();
        let found = walk("/var/lib/etcd", shallow.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(!found.cut && found.files.len() == 1, "{found:?}");
        std::fs::remove_dir_all(shallow).unwrap();
    }

    /// The entry bound ends the whole walk: the folders still waiting when it
    /// is reached are not entered, so a root session cannot make the walk
    /// pay for each of many full folders in turn.
    #[test]
    fn the_entry_bound_ends_the_walk_and_not_one_folder() {
        let base = scratch("manyfull");
        for d in ["a", "b", "c"] {
            std::fs::create_dir_all(base.join(format!("private/{d}"))).unwrap();
            for n in 0..MAX_SYSTEM_ENTRIES + 100 {
                std::fs::write(base.join(format!("private/{d}/f{n}")), "").unwrap();
            }
        }
        let found = walk("/var/lib/samba", base.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(found.cut);
        assert_eq!(found.folders.len(), 3, "the root, `private` and the one folder it ended in: {:?}", found.folders);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A folder a root session filled with files is read to a bound, not to
    /// its end, and the cut is said; a home is not capped that way.
    #[test]
    fn a_system_root_filled_with_files_is_read_to_a_bound_and_a_home_is_not() {
        let base = scratch("full");
        std::fs::create_dir_all(base.join("private")).unwrap();
        for n in 0..MAX_SYSTEM_ENTRIES + 100 {
            std::fs::write(base.join(format!("private/f{n}")), "").unwrap();
        }
        let found = walk("/var/lib/samba", base.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(found.cut, "the entry bound was hit");
        assert!(found.files.len() <= MAX_SYSTEM_ENTRIES, "{}", found.files.len());
        std::fs::remove_dir_all(&base).unwrap();
        let home = scratch("fullhome");
        std::fs::write(home.join(".npmrc"), "decoy\n").unwrap();
        for n in 0..MAX_SYSTEM_ENTRIES + 100 {
            std::fs::write(home.join(format!("f{n}")), "").unwrap();
        }
        let found = walk("/home/dev", home.to_str().unwrap(), &Guard::none(), &Known::default());
        assert!(!found.cut && found.files.iter().any(|f| f.0 == "/home/dev/.npmrc"), "a home is read whole");
        std::fs::remove_dir_all(home).unwrap();
    }
}
