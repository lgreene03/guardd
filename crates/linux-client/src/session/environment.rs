//! The first measure: the session's environment. It loses every variable
//! whose name `guard-launch`'s patterns match (`launcher::is_credential`),
//! every name the caller lists, and every variable whose value holds a URL
//! with a password (`launcher::has_url_password`). The rest is kept, in
//! order and unchanged, and so is each name the caller asks to keep.
//! The list is needed: the patterns alone miss a name such as `SERVICE_CONN`.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;

use launcher::{has_url_password, is_credential};

use crate::account_socket::JOB_IDENTITY_VARIABLES;
use crate::wire::LocatedFile;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filtered {
    /// What the session starts with.
    pub kept: Vec<(OsString, OsString)>,
    /// The names removed, sorted, each once. Never a value.
    pub removed: Vec<String>,
    /// Names kept at the caller's request that would have been removed,
    /// sorted, each once.
    pub kept_secrets: Vec<String>,
    /// Names `listed` (`--secret`) asked to remove, but that are a
    /// located-credential variable, so were never removed at all: the
    /// workflow's request was not silently ignored, this says
    /// where that was said.
    pub location_exempt: Vec<String>,
    /// Names `listed` (`--secret`) asked to remove, but that are one of
    /// the job's own identifying variables (`account_socket::this_job`),
    /// so were never removed at all, said the same way a located
    /// variable's own exemption is.
    pub job_identity_exempt: Vec<String>,
}

/// Split an environment into what the session keeps and what it loses.
/// `listed` and `keep` are matched exactly, as Linux names are
/// case-sensitive; the patterns ignore case, as `guard-launch`'s do. A name
/// or value that is not UTF-8 is judged by its readable part. Filtering
/// what was kept removes nothing more, so the result is stable.
///
/// A name `matches_location_variable` matches is never removed for being
/// named or patterned as a secret, even where `listed` (`--secret`) names
/// it too: in a job the file such a variable names is the secret, not the
/// variable, which `located` still has to read to find that file. Removing the
/// variable would not remove the file, and would stop `located` from protecting
/// it at all, since `guard-session` may restart itself without a variable this
/// function removes (`linux.rs`, `start_again`), after which it is gone from
/// every later look at the environment, this one included. The exemption does
/// not reach the URL password check, though: a located variable's own value
/// holding a URL with a password in it is removed as any other is, since there
/// is no legitimate reason such a value would need to reach the session,
/// located-credential variables included. Nor does it apply at all where the
/// value is not one `located` can protect: empty, or not an absolute path. A
/// value `located` must mark `unusable` rather than resolve is not a file name
/// handed to `located` at all, so if it instead holds the secret's own
/// content directly, say literal key material, the exemption would leave
/// it in the session's environment untouched, despite being named in
/// `--secret`; the ordinary secret-removal rules apply to such a value
/// exactly as to any other name's.
///
/// A name `account_socket::JOB_IDENTITY_VARIABLES` lists is exempted the
/// same way, by name or pattern, whatever `--secret` says: none of them
/// is ever a credential, so there is no file behind one for naming it in
/// `--secret` to still protect, unlike a located variable's own value.
/// Removing one would not deny a session anything; it would only move
/// the step's own entries into a different job partition than the one
/// its own job-started and job-completed hooks use, reading the
/// process's own environment unfiltered and so never losing it, which
/// defeats the job-wide identity tracking those job partitions exist
/// for (R-032). The exemption still leaves the URL password check in
/// force, as a located variable's own does, though none of these four
/// plain words is ever realistically a URL.
pub fn filter<I: IntoIterator<Item = (OsString, OsString)>>(env: I, listed: &[String], keep: &[String]) -> Filtered {
    let mut out = Filtered::default();
    for (name, value) in env {
        let shown = name.to_string_lossy().into_owned();
        let value_str = value.to_string_lossy();
        let located = matches_location_variable(shown.as_bytes()) && !value_str.is_empty() && std::path::Path::new(value_str.as_ref()).is_absolute();
        let job_identity = JOB_IDENTITY_VARIABLES.contains(&shown.as_str());
        if located && listed.contains(&shown) {
            out.location_exempt.push(shown.clone());
        }
        if job_identity && listed.contains(&shown) {
            out.job_identity_exempt.push(shown.clone());
        }
        let secret = has_url_password(&value_str) || (!located && !job_identity && (listed.contains(&shown) || is_credential(&shown)));
        if !secret {
            out.kept.push((name, value));
        } else if keep.contains(&shown) {
            out.kept_secrets.push(shown);
            out.kept.push((name, value));
        } else {
            out.removed.push(shown);
        }
    }
    for names in [&mut out.removed, &mut out.kept_secrets, &mut out.location_exempt, &mut out.job_identity_exempt] {
        names.sort();
        names.dedup();
    }
    out
}

/// An environment variable CI tooling sets to point a credential or
/// configuration file away from its usual place.
pub struct Row {
    /// The name or names it is read by: more than one where the tool
    /// itself reads more than one spelling.
    pub names: &'static [&'static str],
    /// Where its value is a folder's path rather than the file's own, the
    /// name of the file inside it.
    pub file_in: Option<&'static str>,
    /// Whether the tool itself reads `names` without regard to case: where
    /// true, every name present under any case is a candidate, and the last one
    /// found in the environment's own order is used, the way a real shell's
    /// last assignment of a variable stands; where false, `names` are matched
    /// exactly, and the first found is used, as Linux names are case-sensitive
    /// and a real environment holds one spelling of each at a time.
    pub case_insensitive: bool,
}

/// - `AWS_SHARED_CREDENTIALS_FILE`: the AWS CLI's own file of access
///   keys, `~/.aws/credentials` by default (AWS CLI user guide,
///   "environment variables to configure the AWS CLI").
/// - `GOOGLE_APPLICATION_CREDENTIALS`, `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`
///   and `GOOGLE_GHA_CREDS_PATH`: the credentials file
///   `google-github-actions/auth` writes into the job's workspace, which
///   it also names by these three variables, all pointing at the one
///   file.
/// - `DOCKER_CONFIG`: the folder holding the Docker CLI's own
///   configuration, `config.json` in it (Docker CLI reference,
///   "environment variables" and "change the .docker directory").
/// - `NPM_CONFIG_USERCONFIG`: npm's per-user configuration file,
///   `~/.npmrc` by default, which npm itself reads under any case (npm's
///   configuration documentation, "npmrc files" and the `userconfig`
///   setting, matched as `/^npm_config_/i`, so case is never part of its
///   own meaning).
/// - `PIP_CONFIG_FILE`: a file pip loads last, overriding every other of
///   its configuration files, which may itself hold an index URL with a
///   password (pip's configuration documentation).
pub const LOCATED_CREDENTIALS: &[Row] = &[
    Row { names: &["AWS_SHARED_CREDENTIALS_FILE"], file_in: None, case_insensitive: false },
    Row { names: &["GOOGLE_APPLICATION_CREDENTIALS"], file_in: None, case_insensitive: false },
    Row { names: &["CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"], file_in: None, case_insensitive: false },
    Row { names: &["GOOGLE_GHA_CREDS_PATH"], file_in: None, case_insensitive: false },
    Row { names: &["DOCKER_CONFIG"], file_in: Some("config.json"), case_insensitive: false },
    Row { names: &["NPM_CONFIG_USERCONFIG"], file_in: None, case_insensitive: true },
    Row { names: &["PIP_CONFIG_FILE"], file_in: None, case_insensitive: false },
];

/// Whether a row's own name matches `name`, respecting that row's case
/// sensitivity.
fn row_matches(row: &Row, name: &str) -> bool {
    if row.case_insensitive { row.names.iter().any(|n| n.eq_ignore_ascii_case(name)) } else { row.names.contains(&name) }
}

/// Whether `name` is one `LOCATED_CREDENTIALS` reads by, respecting each
/// row's own case sensitivity: for keeping such a name back from a step's
/// `GITHUB_ENV` (`command_files.rs`), so an earlier step cannot switch
/// R-032 off for a later one by setting one to a value such as
/// `/dev/null`, and for exempting it from `--secret`'s removal. A name that is
/// not UTF-8 matches nothing.
pub fn matches_location_variable(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else { return false };
    LOCATED_CREDENTIALS.iter().any(|row| row_matches(row, name))
}

/// What `located` found: the files a CI step's own environment located as
/// a credential, and the names of variables present whose value could not
/// be used as one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Located {
    pub files: Vec<LocatedFile>,
    /// A variable present whose value is not an absolute path at all:
    /// relative, empty, or `~`-led, which GitHub's own `env:` key never
    /// expands. Sorted and never a value.
    pub unusable: Vec<&'static str>,
}

/// The most links `resolve_dangling_symlink` follows before giving up: a
/// normal filesystem's own cap on a symlink loop is around this, a
/// reasonable ceiling for a chain that is not one at all, just
/// unusually long.
const MAX_SYMLINK_DEPTH: u32 = 40;

/// Where `p` itself is a symbolic link whose target does not exist yet,
/// so `canonicalize` on `p` fails even though `p` is there, the path
/// that will actually be opened once the target is made: the link's own
/// target, resolved against the link's own folder where it is relative,
/// with the same containing-folder fallback `located` already gives a
/// plain missing file applied to the target itself where it, in turn,
/// does not yet exist. Protecting the link's own name instead would name the
/// wrong path entirely: the kernel resolves a symbolic link before an open
/// reaches a decision, so the link's own name is never the one `path_of` reads
/// back, before or after the target is made.
///
/// A chain of more than one such link is followed, each hop's own target
/// read and resolved the same way, up to `MAX_SYMLINK_DEPTH`: were one hop
/// alone followed, `l1 -> l2 -> target2` would protect `l2`'s own name, not
/// `target2`'s, where `target2` does not exist either. A loop, or a chain longer
/// than the cap, gives none rather than running forever, the same as anything
/// that is not itself a symbolic link, or whose target the kernel refuses to
/// read: `located`'s own plain fallback then protects the link's own name
/// instead, not the chain's real, eventual target. That is not a safe fallback,
/// only the least unsafe name there is to give: the kernel resolves a symbolic
/// link before an open reaches a decision (this function's own doc comment,
/// above), so an open through the link is never reported under the link's own
/// name at all, only its target's, which this could not resolve. The session is
/// effectively unprotected for whatever the loop or the overlong chain actually
/// leads to, not safely protected under the wrong name.
fn resolve_dangling_symlink(p: &std::path::Path) -> Option<std::path::PathBuf> {
    let meta = std::fs::symlink_metadata(p).ok()?;
    if !meta.is_symlink() {
        return None;
    }
    let mut target = p.to_path_buf();
    for _ in 0..MAX_SYMLINK_DEPTH {
        let link = std::fs::read_link(&target).ok()?;
        target = if link.is_absolute() { link } else { target.parent()?.join(link) };
        if let Ok(real) = std::fs::canonicalize(&target) {
            return Some(real);
        }
        match std::fs::symlink_metadata(&target) {
            // Another hop: the target just read is itself a symbolic
            // link whose own target does not exist yet either.
            Ok(m) if m.is_symlink() => continue,
            // The chain ends in a plain absent path, or one whose own
            // folder is not there yet: protect it the same way a value
            // that was never a link is, the containing folder resolved
            // and the file's own name kept.
            _ => {
                let real_parent = std::fs::canonicalize(target.parent()?).ok()?;
                return Some(real_parent.join(target.file_name()?));
            }
        }
    }
    None
}

/// The files `LOCATED_CREDENTIALS`' variables name in `env`, each once, in
/// the table's order, resolved as `guard-session` can read them: a
/// credential file a CI step's own environment locates away from a fixed
/// path. `env` must be the environment as the process holds it, before
/// `filter` removes anything, since naming a location variable in
/// `--secret` must not switch its protection off: the file the variable names
/// is the secret, in a job, whatever `filter` does with the variable's own
/// name. Given more than once, a row's own case sensitivity decides which value
/// is used (`Row::case_insensitive`). An empty value is treated as unset, as
/// npm itself treats one, not as unusable.
///
/// A value is resolved by `std::fs::canonicalize` where the whole path
/// already names something, so a `//`, a `/./`, a `..` or a folder
/// reached through a symbolic link is read as the one real file it is,
/// and its device and inode are read too, so a hard link or a rename to
/// it is matched later by either. Where nothing is there yet, only the
/// containing folder is resolved so, and the file's own name kept as given, so
/// the path is still protected once something is written there: canonicalising
/// the whole path would need it to exist already, so a target a step locates
/// before writing it would get no protection at all for the rest of the
/// session. A value that is not an absolute path to begin with, such as a
/// relative one or one `~`-led, is unusable and never guessed at: it is named
/// in `unusable`, a missing measure (`linux.rs`), since a credential's own
/// variable left unprotected by a resolution that cannot be made is the wrong
/// default. A value that leads to something other than a regular file, such as
/// a device node (`/dev/null`, a real idiom for "load no configuration" with
/// more than one of these tools), a folder, a FIFO or a socket, is skipped
/// rather than protected or named as unusable: there is no legitimate reason a
/// located credential file would be one, and whether fanotify even offers an
/// open of one for a decision is known to vary by kernel version. Where the
/// value's own final component is a symbolic link whose own target is not there
/// yet, the target is what gets protected, not the link's own name
/// (`resolve_dangling_symlink`): the kernel resolves the link before an open of
/// it reaches a decision, so the link's own name is never the path a decision
/// is actually made against.
pub fn located(env: &[(OsString, OsString)]) -> Located {
    let mut out = Located::default();
    'rows: for row in LOCATED_CREDENTIALS {
        let mut value: Option<&OsString> = None;
        for (k, v) in env {
            let Some(k) = k.to_str() else { continue };
            if !row_matches(row, k) {
                continue;
            }
            value = Some(v);
            if !row.case_insensitive {
                break;
            }
        }
        let Some(value) = value else { continue 'rows };
        if value.is_empty() {
            continue 'rows;
        }
        let mut p = std::path::PathBuf::from(value);
        if let Some(name) = row.file_in {
            p.push(name);
        }
        if !p.is_absolute() {
            out.unusable.push(row.names[0]);
            continue 'rows;
        }
        let real = match std::fs::canonicalize(&p) {
            Ok(real) => real,
            Err(_) => match resolve_dangling_symlink(&p) {
                Some(real) => real,
                None => {
                    let (Some(parent), Some(file_name)) = (p.parent(), p.file_name()) else {
                        out.unusable.push(row.names[0]);
                        continue 'rows;
                    };
                    let Ok(real_parent) = std::fs::canonicalize(parent) else {
                        // Not even the folder is there yet: nothing to protect.
                        continue 'rows;
                    };
                    real_parent.join(file_name)
                }
            },
        };
        let ident = match std::fs::metadata(&real) {
            Ok(m) if m.is_file() => Some((m.dev(), m.ino())),
            Ok(_) => continue 'rows,
            Err(_) => None,
        };
        let path = real.into_os_string().into_vec();
        if !out.files.iter().any(|f| f.path == path) {
            out.files.push(LocatedFile { path, ident });
        }
    }
    out.unusable.sort_unstable();
    out.unusable.dedup();
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs.iter().map(|(k, v)| (OsString::from(k), OsString::from(v))).collect()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Four stand-ins, each caught a different way, among variables a step
    /// needs. Every value is made up.
    fn job() -> Vec<(OsString, OsString)> {
        env(&[
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
            ("DEPLOY_TOKEN", "stand-in-1"),
            ("HOME", "/home/runner"),
            ("NODE_AUTH_TOKEN", "stand-in-2"),
            ("DATABASE_URL", "postgres://app:stand-in-3@db.invalid/app"),
            ("SERVICE_CONN", "stand-in-4"),
            ("SERVICE_HOST", "db.invalid"),
            ("GITHUB_WORKSPACE", "/home/runner/work/app/app"),
        ])
    }

    #[test]
    fn stand_ins_go_by_pattern_list_and_url_and_the_rest_stays_in_order() {
        let out = filter(job(), &names(&["SERVICE_CONN"]), &[]);
        assert_eq!(
            out.kept,
            env(&[
                ("PATH", "/usr/local/bin:/usr/bin:/bin"),
                ("HOME", "/home/runner"),
                ("SERVICE_HOST", "db.invalid"),
                ("GITHUB_WORKSPACE", "/home/runner/work/app/app"),
            ])
        );
        assert_eq!(out.removed, ["DATABASE_URL", "DEPLOY_TOKEN", "NODE_AUTH_TOKEN", "SERVICE_CONN"]);
        assert!(out.kept_secrets.is_empty());
    }

    #[test]
    fn without_the_list_the_patterns_miss_an_ordinary_name() {
        let out = filter(job(), &[], &[]);
        assert!(out.kept.contains(&(OsString::from("SERVICE_CONN"), OsString::from("stand-in-4"))));
        assert!(!out.removed.contains(&"SERVICE_CONN".to_string()));
    }

    #[test]
    fn the_job_tokens_ci_md_names_go_by_their_names_and_the_request_url_stays() {
        let out = filter(
            env(&[
                ("AWS_SESSION_TOKEN", "x"),
                ("AWS_SECRET_ACCESS_KEY", "x"),
                ("AWS_ACCESS_KEY_ID", "x"),
                ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "x"),
                ("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.invalid/request"),
                ("GITHUB_TOKEN", "x"),
                ("INPUT_TOKEN", "x"),
            ]),
            &[],
            &[],
        );
        assert_eq!(
            out.removed,
            [
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
                "GITHUB_TOKEN",
                "INPUT_TOKEN"
            ]
        );
        assert_eq!(out.kept, env(&[("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.invalid/request")]));
    }

    #[test]
    fn a_listed_name_is_matched_exactly() {
        let out = filter(env(&[("service_conn", "a"), ("SERVICE_CONN", "b")]), &names(&["SERVICE_CONN"]), &[]);
        assert_eq!(out.kept, env(&[("service_conn", "a")]));
        assert_eq!(out.removed, ["SERVICE_CONN"]);
    }

    /// Naming a located-credential variable in `--secret`
    /// (`listed`) must not remove it, since the file it names, not the
    /// variable, is the secret in a job, and `guard-session` may restart
    /// itself without a variable `filter` removes, after which `located`
    /// could never find it again in any later invocation.
    #[test]
    fn a_located_variable_is_never_removed_even_if_listed() {
        let out = filter(env(&[("AWS_SHARED_CREDENTIALS_FILE", "/home/runner/.aws/ci-credentials"), ("GITHUB_TOKEN", "x")]), &names(&["AWS_SHARED_CREDENTIALS_FILE", "GITHUB_TOKEN"]), &[]);
        assert_eq!(out.kept, env(&[("AWS_SHARED_CREDENTIALS_FILE", "/home/runner/.aws/ci-credentials")]));
        assert_eq!(out.removed, ["GITHUB_TOKEN"]);
        assert!(out.kept_secrets.is_empty(), "kept outright, not as a named exception");
    }

    /// The exemption only applies where the value is one `located` could
    /// actually protect, an absolute path; where it is not, such as literal key
    /// material held directly rather than a path to a file, `located` can give
    /// it no protection at all, so naming it in `--secret` must still remove
    /// it, the same as any other name's.
    #[test]
    fn a_located_variable_whose_value_is_not_an_absolute_path_is_still_removed_if_listed() {
        let out = filter(env(&[("GOOGLE_APPLICATION_CREDENTIALS", "{\"type\":\"service_account\",\"private_key\":\"stand-in\"}")]), &names(&["GOOGLE_APPLICATION_CREDENTIALS"]), &[]);
        assert!(out.kept.is_empty(), "no file-level protection applies, so the ordinary rule removes it");
        assert_eq!(out.removed, ["GOOGLE_APPLICATION_CREDENTIALS"]);
        assert!(out.location_exempt.is_empty(), "not exempted, since nothing about it is actually protected");
        // An absolute value is still exempted as before.
        let out = filter(env(&[("GOOGLE_APPLICATION_CREDENTIALS", "/home/runner/gha-creds.json")]), &names(&["GOOGLE_APPLICATION_CREDENTIALS"]), &[]);
        assert!(!out.kept.is_empty());
        assert_eq!(out.location_exempt, ["GOOGLE_APPLICATION_CREDENTIALS"]);
    }

    /// The exemption does not reach the URL password check:
    /// a located variable's own value holding a URL with a password is
    /// still removed, since there is no legitimate reason such a value
    /// would need to reach the session.
    #[test]
    fn a_located_variables_url_password_is_still_removed() {
        let out = filter(env(&[("PIP_CONFIG_FILE", "https://user:s3cret@host/pip.conf")]), &[], &[]);
        assert!(out.kept.is_empty());
        assert_eq!(out.removed, ["PIP_CONFIG_FILE"]);
    }

    /// Naming a located variable in `--secret` is said, not a
    /// silent no-op, even though the variable itself is never removed.
    #[test]
    fn naming_a_located_variable_in_secret_is_said() {
        let out = filter(env(&[("AWS_SHARED_CREDENTIALS_FILE", "/home/runner/.aws/ci-credentials")]), &names(&["AWS_SHARED_CREDENTIALS_FILE"]), &[]);
        assert_eq!(out.location_exempt, ["AWS_SHARED_CREDENTIALS_FILE"]);
        assert!(!out.kept.is_empty());
        let out = filter(env(&[("AWS_SHARED_CREDENTIALS_FILE", "/home/runner/.aws/ci-credentials")]), &[], &[]);
        assert!(out.location_exempt.is_empty(), "not named unless --secret actually asked for it");
    }

    /// `--secret` naming one of the job's own identifying variables must
    /// not remove it: doing so would move a step's own entries into a
    /// different job partition than its own job-started and
    /// job-completed hooks use, defeating job-wide identity tracking
    /// (R-032) rather than redacting anything a credential.
    #[test]
    fn a_job_identity_variable_is_never_removed_even_if_listed() {
        for name in ["RUNNER_NAME", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB"] {
            let out = filter(env(&[(name, "stand-in"), ("GITHUB_TOKEN", "x")]), &names(&[name, "GITHUB_TOKEN"]), &[]);
            assert_eq!(out.kept, env(&[(name, "stand-in")]), "{name} is kept outright");
            assert_eq!(out.removed, ["GITHUB_TOKEN"]);
            assert!(out.kept_secrets.is_empty(), "kept outright, not as a named exception");
            assert_eq!(out.job_identity_exempt, [name], "{name}'s own exemption is said");
        }
        // Not named unless --secret actually asked for it.
        let out = filter(env(&[("GITHUB_JOB", "build")]), &[], &[]);
        assert!(out.job_identity_exempt.is_empty());
    }

    #[test]
    fn a_kept_name_stays_and_is_reported_only_if_it_would_have_gone() {
        let out = filter(
            env(&[("OPENAI_API_KEY", "x"), ("SERVICE_HOST", "y"), ("GITHUB_TOKEN", "z")]),
            &[],
            &names(&["OPENAI_API_KEY", "SERVICE_HOST"]),
        );
        assert_eq!(out.kept, env(&[("OPENAI_API_KEY", "x"), ("SERVICE_HOST", "y")]));
        assert_eq!(out.kept_secrets, ["OPENAI_API_KEY"]);
        assert_eq!(out.removed, ["GITHUB_TOKEN"]);
    }

    #[test]
    fn a_name_given_twice_is_reported_once() {
        let out = filter(env(&[("A_TOKEN", "1"), ("A_TOKEN", "2"), ("K_TOKEN", "3"), ("K_TOKEN", "4")]), &[], &names(&["K_TOKEN"]));
        assert_eq!(out.removed, ["A_TOKEN"]);
        assert_eq!(out.kept_secrets, ["K_TOKEN"]);
        assert_eq!(out.kept.len(), 2);
    }

    /// A scratch folder of this test's own, removed first, for files
    /// `located` can actually resolve.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-located-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch folder");
        // Canonical, since `located` resolves to the real path: on macOS
        // the system's own temporary folder is itself reached through a
        // symbolic link (`/var` to `/private/var`).
        std::fs::canonicalize(&dir).expect("a real path")
    }

    fn write(path: &std::path::Path) {
        std::fs::write(path, b"stand-in").expect("a stand-in file");
    }

    /// The CI profile's own targets: each configured variable present in the
    /// environment, in the table's order, locates the real file it leads
    /// to, a folder's variable naming the file inside it, by its device
    /// and inode too; `//`, `/./` and a folder reached through a symbolic
    /// link are all read as the one real file, and `filter` is never asked,
    /// since the file a variable names is the secret whatever `--secret` lists.
    #[test]
    fn located_resolves_each_configured_variable_present_to_its_real_file_and_identity() {
        let dir = scratch("resolve");
        let aws = dir.join("ci-credentials");
        write(&aws);
        let aws_ident = (std::fs::metadata(&aws).unwrap().dev(), std::fs::metadata(&aws).unwrap().ino());
        let gha = dir.join("gha-creds-x.json");
        write(&gha);
        let docker_dir = dir.join(".docker-ci");
        std::fs::create_dir(&docker_dir).unwrap();
        write(&docker_dir.join("config.json"));
        let link = dir.join("linked");
        std::os::unix::fs::symlink(&dir, &link).expect("a symbolic link to the folder");
        let out = located(&env(&[
            ("GOOGLE_GHA_CREDS_PATH", gha.to_str().unwrap()),
            ("AWS_SHARED_CREDENTIALS_FILE", &format!("{}//./ci-credentials", link.display())),
            ("DOCKER_CONFIG", docker_dir.to_str().unwrap()),
            ("SERVICE_HOST", "db.invalid"),
        ]));
        assert_eq!(
            out.files,
            [
                LocatedFile { path: aws.as_os_str().as_bytes().to_vec(), ident: Some(aws_ident) },
                LocatedFile { path: gha.as_os_str().as_bytes().to_vec(), ident: Some((std::fs::metadata(&gha).unwrap().dev(), std::fs::metadata(&gha).unwrap().ino())) },
                LocatedFile {
                    path: docker_dir.join("config.json").as_os_str().as_bytes().to_vec(),
                    ident: Some((std::fs::metadata(docker_dir.join("config.json")).unwrap().dev(), std::fs::metadata(docker_dir.join("config.json")).unwrap().ino()))
                },
            ]
        );
        assert!(out.unusable.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hard link to the located file, under another path
    /// entirely, has the same device and inode, so a step that hard-links
    /// or renames its way around the exact path is still caught later by
    /// its identity.
    #[test]
    fn located_reads_the_identity_a_hard_link_would_share() {
        let dir = scratch("hardlink");
        let real = dir.join("ci-credentials");
        write(&real);
        let hard = dir.join("also-ci-credentials");
        std::fs::hard_link(&real, &hard).expect("a hard link");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", real.to_str().unwrap())]));
        let m = std::fs::metadata(&hard).unwrap();
        assert_eq!(out.files, [LocatedFile { path: real.as_os_str().as_bytes().to_vec(), ident: Some((m.dev(), m.ino())) }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A value that is not an absolute path to begin with,
    /// relative or `~`-led, which GitHub's own `env:` key never expands,
    /// is unusable and never guessed at: named, not silently skipped.
    #[test]
    fn a_relative_or_tilde_value_is_unusable_not_silently_skipped() {
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", "relative.creds"), ("GOOGLE_GHA_CREDS_PATH", "~/.gha-creds.json")]));
        assert!(out.files.is_empty());
        assert_eq!(out.unusable, ["AWS_SHARED_CREDENTIALS_FILE", "GOOGLE_GHA_CREDS_PATH"]);
    }

    /// An empty value is treated as unset, the way npm itself
    /// treats one, not as unusable: a step that never writes the
    /// variable at all is not made to fail every other step in the job.
    #[test]
    fn an_empty_value_is_treated_as_unset_not_unusable() {
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", "")]));
        assert!(out.files.is_empty() && out.unusable.is_empty());
    }

    /// Canonicalising the whole path would need it to exist already, so a step
    /// that locates a variable toward a file it only writes later in the same
    /// session would get no protection at all for the rest of it. Resolving the
    /// containing folder and keeping the file's own name still protects the
    /// path from the start, before anything is written there.
    #[test]
    fn a_target_that_does_not_exist_yet_is_still_protected_by_its_path() {
        let dir = scratch("not-yet");
        let link = dir.join("linked");
        std::os::unix::fs::symlink(&dir, &link).expect("a symbolic link to the folder");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", link.join("creds").to_str().unwrap())]));
        assert_eq!(out.files, [LocatedFile { path: dir.join("creds").as_os_str().as_bytes().to_vec(), ident: None }]);
        assert!(out.unusable.is_empty());
        // Once the file is made, a fresh resolution reads its identity too,
        // at the same, already-protected path.
        write(&dir.join("creds"));
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", link.join("creds").to_str().unwrap())]));
        let m = std::fs::metadata(dir.join("creds")).unwrap();
        assert_eq!(out.files, [LocatedFile { path: dir.join("creds").as_os_str().as_bytes().to_vec(), ident: Some((m.dev(), m.ino())) }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A value whose folder is not there yet either is nothing to protect,
    /// not a failure: the same as a file not there yet.
    #[test]
    fn a_value_whose_folder_is_not_there_yet_is_not_unusable() {
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/guard-located/no-folder/creds")]));
        assert!(out.files.is_empty() && out.unusable.is_empty());
    }

    /// A value whose own final component is a symbolic link to a target that is
    /// not there yet is protected at the target's own eventual name, not the
    /// link's: the kernel resolves the link before an open of it ever reaches a
    /// decision, so the link's own name is never the path `path_of` reads
    /// back, writing through the link and reading the real file it leads
    /// to both included.
    #[test]
    fn a_dangling_symlink_as_the_values_final_component_protects_its_eventual_target() {
        let dir = scratch("dangling-link");
        let link = dir.join("creds");
        std::os::unix::fs::symlink(dir.join("real-creds"), &link).expect("a dangling symbolic link");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", link.to_str().unwrap())]));
        assert_eq!(out.files, [LocatedFile { path: dir.join("real-creds").as_os_str().as_bytes().to_vec(), ident: None }], "the link's own eventual target, not its own name");
        assert!(out.unusable.is_empty());
        // Once the target is made, through the link as a real write would,
        // a fresh resolution reads its identity at the same real name.
        write(&dir.join("real-creds"));
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", link.to_str().unwrap())]));
        let m = std::fs::metadata(dir.join("real-creds")).unwrap();
        assert_eq!(out.files, [LocatedFile { path: dir.join("real-creds").as_os_str().as_bytes().to_vec(), ident: Some((m.dev(), m.ino())) }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A relative target of a dangling link is resolved against the
    /// link's own folder, not the current directory.
    #[test]
    fn a_dangling_symlinks_relative_target_is_resolved_against_its_own_folder() {
        let dir = scratch("dangling-relative");
        let link = dir.join("creds");
        std::os::unix::fs::symlink("real-creds", &link).expect("a dangling symbolic link with a relative target");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", link.to_str().unwrap())]));
        assert_eq!(out.files, [LocatedFile { path: dir.join("real-creds").as_os_str().as_bytes().to_vec(), ident: None }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A chain of more than one dangling link is followed all the way to its
    /// real, eventual target, not only the first hop. `l1 -> l2 -> real`, with
    /// `real` absent: stopping after one hop would protect `l2`'s own name, not
    /// `real`'s.
    #[test]
    fn a_chain_of_two_dangling_symlinks_is_followed_to_its_real_target() {
        let dir = scratch("dangling-chain");
        let (l1, l2, real) = (dir.join("l1"), dir.join("l2"), dir.join("real"));
        std::os::unix::fs::symlink(&l2, &l1).expect("l1 -> l2");
        std::os::unix::fs::symlink(&real, &l2).expect("l2 -> real");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", l1.to_str().unwrap())]));
        assert_eq!(out.files, [LocatedFile { path: real.as_os_str().as_bytes().to_vec(), ident: None }]);
        write(&real);
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", l1.to_str().unwrap())]));
        let m = std::fs::metadata(&real).unwrap();
        assert_eq!(out.files, [LocatedFile { path: real.as_os_str().as_bytes().to_vec(), ident: Some((m.dev(), m.ino())) }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A symbolic link that loops back on itself is given up on rather
    /// than followed forever: `located`'s own plain fallback then
    /// protects the loop's own first name, which is not a safe fallback
    /// (the kernel resolves a link before an open reaches a decision, so an
    /// open through the loop is never reported under its own first name at all,
    /// meaning the session is effectively unprotected here, not safely covered
    /// under the wrong name).
    #[test]
    fn a_symlink_loop_is_given_up_on_not_followed_forever() {
        let dir = scratch("dangling-loop");
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::os::unix::fs::symlink(&b, &a).expect("a -> b");
        std::os::unix::fs::symlink(&a, &b).expect("b -> a");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", a.to_str().unwrap())]));
        assert_eq!(
            out.files,
            [LocatedFile { path: a.as_os_str().as_bytes().to_vec(), ident: None }],
            "the loop's own first name, effectively unprotected since no real open is ever reported under it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A value that leads to something other than a regular file, a device node
    /// among them, is skipped rather than protected or named unusable:
    /// `/dev/null` is a real idiom for "load no configuration" with more than
    /// one of these tools, and fanotify's own behaviour for a device varies by
    /// kernel version.
    #[test]
    fn a_value_leading_to_a_device_node_or_a_folder_is_skipped() {
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")]));
        assert!(out.files.is_empty() && out.unusable.is_empty(), "a device node");
        let dir = scratch("not-a-file");
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", dir.to_str().unwrap())]));
        assert!(out.files.is_empty() && out.unusable.is_empty(), "a folder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// npm's own variable takes the last value set, as a real
    /// shell's last assignment of a name stands, under any mix of case;
    /// no other row does.
    #[test]
    fn npms_variable_takes_the_last_value_under_any_case() {
        let dir = scratch("npm-last");
        let first = dir.join("first.npmrc");
        let last = dir.join("last.npmrc");
        write(&first);
        write(&last);
        let out = located(&env(&[("NPM_CONFIG_USERCONFIG", first.to_str().unwrap()), ("npm_config_userconfig", last.to_str().unwrap())]));
        assert_eq!(out.files[0].path, last.as_os_str().as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An absolute path that names nothing yet is not a failure: there is
    /// no file there to protect until one is made.
    #[test]
    fn an_absolute_path_with_nothing_there_yet_is_not_unusable() {
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/guard-located/not-there")]));
        assert!(out.files.is_empty() && out.unusable.is_empty());
    }

    #[test]
    fn located_finds_nothing_when_no_variable_is_set() {
        let out = located(&job());
        assert!(out.files.is_empty() && out.unusable.is_empty());
    }

    /// npm itself reads its per-user config path from either
    /// spelling of the variable, so `located` matches both, but no other
    /// row's name is matched case-insensitively, which would claim a
    /// case-insensitivity for AWS, Google, Docker or pip not sourced from
    /// any of their own documentation.
    #[test]
    fn npms_variable_is_matched_under_either_spelling_but_no_other_rows_is() {
        let dir = scratch("npmrc");
        let rc = dir.join(".npmrc");
        write(&rc);
        let out = located(&env(&[("npm_config_userconfig", rc.to_str().unwrap())]));
        assert_eq!(out.files, [LocatedFile { path: rc.as_os_str().as_bytes().to_vec(), ident: Some((std::fs::metadata(&rc).unwrap().dev(), std::fs::metadata(&rc).unwrap().ino())) }]);
        let out = located(&env(&[("aws_shared_credentials_file", rc.to_str().unwrap())]));
        assert!(out.files.is_empty(), "AWS's own variable is not matched lower-cased");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn located_keeps_the_first_of_a_name_given_twice() {
        let dir = scratch("twice");
        let a = dir.join("a");
        let b = dir.join("b");
        write(&a);
        write(&b);
        let out = located(&env(&[("AWS_SHARED_CREDENTIALS_FILE", a.to_str().unwrap()), ("AWS_SHARED_CREDENTIALS_FILE", b.to_str().unwrap())]));
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].path, a.as_os_str().as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `matches_location_variable` matches every row, npm's under any case
    /// included, so an earlier step cannot switch R-032 off for a later one
    /// through `GITHUB_ENV` by any spelling.
    #[test]
    fn matches_location_variable_covers_every_row_npms_under_any_case() {
        for n in ["AWS_SHARED_CREDENTIALS_FILE", "GOOGLE_APPLICATION_CREDENTIALS", "DOCKER_CONFIG", "NPM_CONFIG_USERCONFIG", "npm_config_userconfig", "Npm_Config_Userconfig", "PIP_CONFIG_FILE"] {
            assert!(matches_location_variable(n.as_bytes()), "{n}");
        }
        assert!(!matches_location_variable(b"aws_shared_credentials_file"), "AWS's own name is not matched lower-cased");
    }

    #[test]
    fn filtering_what_was_kept_removes_nothing_more() {
        let odd = OsString::from_vec(vec![b'Y', 0xfe]);
        let mut input = job();
        input.push((odd.clone(), odd.clone()));
        input.push((OsString::from("=X_TOKEN"), OsString::from("v")));
        input.push((OsString::from("KEPT_SECRET"), OsString::from("v")));
        let listed = names(&["SERVICE_CONN"]);
        let keep = names(&["KEPT_SECRET"]);
        let once = filter(input, &listed, &keep);
        let twice = filter(once.kept.clone(), &listed, &keep);
        assert!(twice.removed.is_empty());
        assert_eq!(twice.kept, once.kept);
        assert_eq!(twice.kept_secrets, once.kept_secrets);
        assert!(once.kept.contains(&(odd.clone(), odd)));
    }
}
