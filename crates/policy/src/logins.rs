//! The logins of cloud and command-line tools in a Linux home (R-015), and
//! the NSS shared databases' private keys (R-020), each by the place its
//! tool's own documentation gives. A session may not open one; no consumer
//! is bound to a tool login, so a tool is run from the developer's own
//! terminal, as Google Cloud's is. Every name is in lower case, and every
//! arm applies on Linux alone (`Platform::linux_only`).

use crate::{DESKTOP_KEYRING, Protected, TERRAFORM, TOOL_LOGIN};

/// An NSS shared database's private keys, which Chromium keeps its client
/// certificates' keys in (R-020, a desktop keyring's kind): `key4.db`, and
/// the older `key3.db`. The certificates beside them, `cert9.db`, stay
/// readable.
pub const NSS_KEYS: Protected = Protected { what: "browser's private-key database", ..DESKTOP_KEYRING };

/// The tools' folders, below `~/.config`, that hold nothing but their own
/// settings and logins, each with the file that holds the login:
/// `doctl/config.yaml` (doctl's README), `hcloud/cli.toml` (the option's
/// default in hcloud's source), `netlify/config.json` (Netlify's CLI guide),
/// `stripe/config.toml` (the Stripe CLI's source) and `glab-cli/config.yml`
/// (GitLab's CLI configuration page).
const CONFIG_LOGINS: [(&str, &str); 5] = [
    ("doctl", "config.yaml"),
    ("hcloud", "cli.toml"),
    ("netlify", "config.json"),
    ("stripe", "config.toml"),
    ("glab-cli", "config.yml"),
];

/// The tools' own folders in the home itself, each with the file that holds
/// the login: Pulumi's `credentials.json` (its state and backends page), and
/// IBM Cloud's `config.json`, in the folder its SDK reads, `~/.bluemix`, or
/// `~/.ibmcloud` where that exists; that the tokens are in it is unverified.
const HOME_LOGINS: [(&str, &str); 3] = [(".pulumi", "credentials.json"), (".bluemix", "config.json"), (".ibmcloud", "config.json")];

/// The file at `rest`, a path below a Linux home, if it is one of these. GitHub's
/// `hub` keeps its token in a file `~/.config/hub` (its manual); Terraform's
/// configuration file, `~/.terraformrc`, can hold a token and is Terraform's
/// own, so a Terraform bound by its file reads it (`terraform.rc` is the
/// Windows name, in `%APPDATA%`, and no name on Linux).
pub(crate) fn file(rest: &[&str]) -> Option<Protected> {
    match rest {
        [".config", tool, name] if CONFIG_LOGINS.contains(&(*tool, *name)) => Some(TOOL_LOGIN),
        [".config", "hub"] => Some(TOOL_LOGIN),
        [dir, name] if HOME_LOGINS.contains(&(*dir, *name)) => Some(TOOL_LOGIN),
        [".terraformrc"] => Some(TERRAFORM),
        [".pki", "nssdb", "key4.db" | "key3.db"] | [".local", "share", "pki", "nssdb", "key4.db" | "key3.db"] => Some(NSS_KEYS),
        _ => None,
    }
}

/// The folder at `rest` that holds such files directly.
pub(crate) fn credential_folder(rest: &[&str]) -> Option<Protected> {
    match rest {
        [".config", tool] if CONFIG_LOGINS.iter().any(|(t, _)| t == tool) => Some(TOOL_LOGIN),
        [dir] if HOME_LOGINS.iter().any(|(d, _)| d == dir) => Some(TOOL_LOGIN),
        [".pki", "nssdb"] | [".local", "share", "pki", "nssdb"] => Some(NSS_KEYS),
        _ => None,
    }
}

/// The folder at `rest` that a walk of the home enters to find them: those
/// that hold them, and the ones that lead to the NSS databases. Only the
/// folders themselves: Pulumi's `bin` and `plugins` hold programs.
pub(crate) fn holds(rest: &[&str]) -> Option<Protected> {
    match rest {
        [".pki"] | [".local", "share", "pki"] => Some(NSS_KEYS),
        _ => credential_folder(rest),
    }
}

/// Whether `rest` is a place only Linux's tools use for these, which means
/// nothing on macOS.
pub(crate) fn linux_only(rest: &[&str]) -> bool {
    match rest {
        [".config", tool, ..] => CONFIG_LOGINS.iter().any(|(t, _)| t == tool) || *tool == "hub",
        [".local", "share", "pki", ..] => true,
        [dir, ..] => HOME_LOGINS.iter().any(|(d, _)| d == dir) || matches!(*dir, ".terraformrc" | ".pki"),
        _ => false,
    }
}
