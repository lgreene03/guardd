//! R-101: the files that hold the machine's own secrets, which a root
//! session (a cluster node's, a CI runner's, a `sudo`-started agent's) can
//! read and no session has a reason to. macOS's are few ([`mac`]); what
//! follows is of Linux's.
//!
//! Two classes, both [`Credential::SystemSecret`]. The keys, Tier 0, are
//! refused to every session: a host key, a keytab, a Kerberos credential
//! cache, the stores of sssd, samba and the KDC, WireGuard, IPsec and TLS
//! keys, a Kubernetes node's keys, a relay's login and a mail spool. The
//! accounts, Tier 1, are the password files; `useradd`, `passwd`, `chage`
//! and `getent` read them by design, and the path alone cannot tell them
//! from a thief, so the daemon tells them and never refuses
//! (`linux-client`'s `decide::system_shape`).
//!
//! Every path is matched as [`crate::normalise`] gives it: components in
//! lower case, `.` and `..` resolved. A public key or certificate beside a
//! named key is not named, except where its whole folder holds secrets, as
//! `/etc/kubernetes/pki` does, where the certificates are refused with the
//! keys. A path a package owns is left out unless a secret is all it holds.
//!
//! Sources opened: sshd(8) for the host keys, MIT Kerberos's defaults for
//! the keytab and the credential cache, NetworkManager's keyfile page,
//! wg-quick(8), pppd(8), kubeadm's pages for the configuration files and
//! `pki`, the kubelet's certificate rotation page, the K3s and RKE2 pages
//! for the kubeconfigs, `token`, `agent-token` and `tls`, GitLab's pages,
//! hier(7) for the mail spools, shadow(5), gshadow(5) and pam_pwhistory(8),
//! and Docker's and Kubernetes's pages for a container's secrets. Unverified,
//! no official page opened or the page differs: the KDC's folders on Debian
//! and Red Hat (MIT's own default is `LOCALSTATEDIR/krb5kdc`), the client
//! keytab folder, sssd's and samba's folders, `wpa_supplicant`'s folder, the
//! TLS key folders, certbot's `keys` and `accounts`, etcd's folder, K3s's
//! `node-token`, RKE2's `cred`, MicroK8s's folder, and the relay logins.

mod more;

use crate::{Credential, Platform, Protected, Tier};

/// The rule's identifier, once, so that a renumbering is this line.
pub const RULE: &str = "R-101";

/// A key or secret: refused to every session.
pub const SYSTEM_KEYS: Protected = Protected { rule: RULE, what: "system key or secret", credential: Credential::SystemSecret, tier: Tier::Zero };

/// The password files: told, never refused.
pub const SYSTEM_ACCOUNTS: Protected = Protected { rule: RULE, what: "account password file", credential: Credential::SystemSecret, tier: Tier::One };

/// macOS's record of an account, a key by its class.
pub const ACCOUNT_RECORD: Protected = Protected { what: "account record that holds a password's hash", ..SYSTEM_KEYS };

/// A Kerberos cache kept as a file on macOS, where one is made only because
/// someone asked for it: Tier 1, so that a pause lets a session's own `git` or
/// `curl` use it.
pub const TICKET_CACHE: Protected = Protected { what: "Kerberos ticket cache", tier: Tier::One, ..SYSTEM_KEYS };

/// A mail spool, a key by its class.
pub const MAIL_SPOOL: Protected = Protected { what: "mail spool", ..SYSTEM_KEYS };

/// Whether `p` is one of this rule's.
pub fn is_system(p: Protected) -> bool {
    p.rule == RULE
}

/// Whether `p` is the accounts class, which is told and never refused.
pub fn is_accounts(p: Protected) -> bool {
    p == SYSTEM_ACCOUNTS
}

/// Whether macOS's file at `path` is one `sshd` reads to take a sign-in: a host
/// key or the keytab.
pub fn sign_in_key(path: &str) -> bool {
    crate::place(path).is_some_and(|p| match p.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["private", "etc", "ssh", name] => name.starts_with("ssh_host_"),
        ["private", "etc", "krb5.keytab"] => true,
        _ => false,
    })
}

/// The folders the start's walk enters, so that a link made to a secret is
/// known by its inode: every one that exists is walked from itself, with
/// the same bounds as a home. `/etc` is among them for the files directly
/// in it; it is never marked as a folder ([`busy`]). Never walked, as a
/// folder a session can make unbounded: `/tmp`, `/var/tmp` and the mail
/// spools, whose files are known by their names alone.
pub const ROOTS: &[&str] = &[
    "/etc",
    "/var/lib/sss",
    "/var/lib/samba",
    "/var/lib/krb5kdc",
    "/var/kerberos",
    "/var/lib/kubelet",
    "/var/lib/etcd",
    "/var/lib/rancher",
    "/var/snap/microk8s/current/credentials",
    "/opt/vault",
    "/usr/share/secureboot",
    "/var/backups",
    "/var/lib/amazon/ssm",
    "/var/lib/bluetooth",
    "/var/lib/cloud/instances",
    "/var/lib/dkms",
    "/var/lib/docker/swarm",
    "/var/lib/iwd",
    "/var/lib/jenkins",
    "/var/lib/k0s/pki",
    "/var/lib/minikube/certs",
    "/var/lib/rabbitmq",
    "/var/lib/sbctl",
    "/var/lib/shim-signed",
    "/var/lib/systemd",
    "/var/lib/tailscale",
    "/var/lib/waagent",
    "/var/lib/zerotier-one",
];

/// The folders whose files are opened by every program that starts, which
/// an inode mark on the folder itself would answer one event for each of.
pub fn busy(folder: &str) -> bool {
    folder == "/etc"
}

/// The file directly in a folder a session can make as large as it likes,
/// or at a place a tmpfs holds, which is named but never walked.
const NAMED_ONLY: &[&str] = &["/tmp", "/var/tmp", "/var/mail", "/var/spool/mail", "/run/secrets", "/var/run/secrets"];

/// The folders of [`NAMED_ONLY`], for the status line and the tests.
pub fn named_only() -> &'static [&'static str] {
    NAMED_ONLY
}

/// The most test places a start accepts (`--test-system-place`).
pub const MAX_TEST_PLACES: usize = 8;

/// The credential at `parts`, a path's normalised components, on `platform`.
pub fn protected(platform: Platform, parts: &[&str]) -> Option<Protected> {
    if platform != Platform::Linux {
        return mac(parts);
    }
    match parts {
        ["etc", rest @ ..] => etc(rest),
        ["var", rest @ ..] => var(rest),
        ["tmp", name] => cache(name),
        ["run", rest @ ..] => run(rest),
        _ => None,
    }
    .or_else(|| more::file(parts))
}

/// Whether `parts` is a folder that holds named files, directly or by
/// holding a folder that does: each root, each folder between it and a
/// secret, and any folder inside one whose files are all secrets.
pub fn folder(platform: Platform, parts: &[&str]) -> Option<Protected> {
    if platform != Platform::Linux {
        return mac_folder(parts);
    }
    let held = match parts {
        ["etc"] => true,
        ["etc", rest @ ..] => etc_folder(rest),
        ["var", rest @ ..] => var_folder(rest),
        ["tmp"] => true,
        ["run", rest @ ..] => matches!(rest, ["secrets", ..] | ["user"] | ["user", _]),
        _ => false,
    };
    (held || more::folder(parts)).then_some(SYSTEM_KEYS)
}

/// Whether `parts` is a folder that holds a named file itself, as `~/.aws`
/// does, not one that only leads to a folder that does ([`folder`]).
pub fn credential_folder(platform: Platform, parts: &[&str]) -> Option<Protected> {
    if platform != Platform::Linux {
        // Anyone makes links in a temporary folder.
        let leads_only = matches!(unlinked(parts), ["tmp"] | ["var", "tmp"] | ["var", "folders", _, _, "t"] | ["var", "db", "dslocal"] | ["var", "db", "dslocal", "nodes"] | ["var", "db", "dslocal", "nodes", _]);
        return mac_folder(parts).filter(|_| !leads_only);
    }
    let leads_only = matches!(
        parts,
        ["etc", "ssl" | "pki" | "networkmanager" | "ipsec.d" | "swanctl" | "letsencrypt" | "rancher"]
            | ["etc", "pki", "tls" | "ca"]
            | ["etc", "rancher", "k3s" | "rke2"]
            | ["var", "kerberos"]
            | ["var", "kerberos", "krb5"]
            | ["var", "lib", "sss" | "samba" | "kubelet" | "rancher"]
            | ["var", "lib", "rancher", "k3s" | "rke2"]
            | ["var", "snap", "microk8s"]
            | ["var", "snap", "microk8s", _]
            | ["run", "user"]
    );
    // A folder only the further places name holds a secret or leads to one.
    let further = more::folder(parts) && !more::holds_one(parts);
    folder(platform, parts).filter(|_| more::holds_one(parts) || !(leads_only || further && !own_folder(parts)))
}

/// `parts` with the `/private` that `/etc`, `/tmp` and `/var` are links into
/// taken off.
fn unlinked<'a, 'b>(parts: &'a [&'b str]) -> &'a [&'b str] {
    match parts {
        ["private", rest @ ..] => rest,
        _ => parts,
    }
}

/// The same on macOS: an account's record in the local directory, which holds
/// its password's hash and which `opendirectoryd` reads for everyone else; the
/// key the System keychain is unlocked with; a host key, a keytab and a
/// Kerberos cache kept as a file, which macOS's own `kinit` makes only when
/// told to.
fn mac(parts: &[&str]) -> Option<Protected> {
    match unlinked(parts) {
        ["var", "db", "dslocal", "nodes", _, "users", _, ..] | ["var", "db", "shadow", _, ..] => Some(ACCOUNT_RECORD),
        // `kcpassword`, which macOS writes where a login is automatic, holds
        // that account's password, hidden by a fixed key.
        ["var", "db", "systemkey"] | ["etc", "krb5.keytab" | "kcpassword"] => Some(SYSTEM_KEYS),
        ["etc", "ssh", name] => host_key(name).then_some(SYSTEM_KEYS),
        ["var", "db", "krb5kdc", name] => kdc_file(name).then_some(SYSTEM_KEYS),
        ["tmp", name] | ["var", "tmp", name] => cache(name).map(|_| TICKET_CACHE),
        // The user's own temporary folder, `$TMPDIR`.
        ["var", "folders", _, _, "t", name] => name.starts_with("krb5cc").then_some(TICKET_CACHE),
        _ => None,
    }
}

fn mac_folder(parts: &[&str]) -> Option<Protected> {
    match unlinked(parts) {
        ["var", "db", "dslocal"] | ["var", "db", "dslocal", "nodes"] | ["var", "db", "dslocal", "nodes", _] | ["var", "db", "dslocal", "nodes", _, "users", ..] | ["var", "db", "shadow", ..] => Some(ACCOUNT_RECORD),
        ["etc", "ssh"] | ["var", "db", "krb5kdc"] => Some(SYSTEM_KEYS),
        ["tmp"] | ["var", "tmp"] | ["var", "folders", _, _, "t"] => Some(TICKET_CACHE),
        _ => None,
    }
}

/// An SSH host key: `ssh_host_TYPE_key`, never the `.pub` or a certificate.
fn host_key(name: &str) -> bool {
    name.strip_prefix("ssh_host_").and_then(|r| r.strip_suffix("_key")).is_some_and(|kind| !kind.is_empty())
}

/// A Kerberos credential cache the library names by default: `krb5cc_` and
/// the user's number, with the suffix `mkstemp` gives.
fn cache(name: &str) -> Option<Protected> {
    name.starts_with("krb5cc_").then_some(SYSTEM_KEYS)
}

/// A file of the KDC's: its database, its stash and its service key.
fn kdc_file(name: &str) -> bool {
    name.starts_with("principal") || name.starts_with(".k5.") || name.ends_with(".keytab") || matches!(name, "stash" | "service.keyfile")
}

/// Whether this module's own tables, not [`more`]'s, name the folder.
fn own_folder(parts: &[&str]) -> bool {
    match parts {
        ["etc", rest @ ..] => rest.is_empty() || etc_folder(rest),
        ["var", rest @ ..] => var_folder(rest),
        _ => false,
    }
}

fn etc(rest: &[&str]) -> Option<Protected> {
    let keys = match rest {
        ["shadow" | "shadow-" | "gshadow" | "gshadow-"] | ["security", "opasswd"] => return Some(SYSTEM_ACCOUNTS),
        ["ssh", name] => host_key(name),
        ["krb5.keytab" | "ipsec.secrets" | "msmtprc"] => true,
        ["krb5", name] => name.ends_with(".keytab"),
        ["krb5kdc", name] => kdc_file(name),
        ["networkmanager", "system-connections", _, ..] | ["wireguard", _, ..] => true,
        ["wpa_supplicant", name] => name.ends_with(".conf"),
        ["ipsec.d", "private", _, ..] | ["swanctl", "private", _, ..] => true,
        ["ppp", "chap-secrets" | "pap-secrets"] => true,
        ["ssl", "private", _, ..] | ["pki", "tls" | "ca", "private", _, ..] => true,
        ["letsencrypt", "archive" | "live" | "keys" | "accounts", _, ..] => true,
        ["kubernetes", "admin.conf" | "super-admin.conf" | "kubelet.conf" | "controller-manager.conf" | "scheduler.conf" | "bootstrap-kubelet.conf"] => true,
        ["kubernetes", "pki", _, ..] => true,
        ["rancher", "k3s", "k3s.yaml"] | ["rancher", "rke2", "rke2.yaml"] => true,
        ["mysql", "debian.cnf"] | ["postfix", "sasl_passwd" | "sasl_passwd.db"] | ["ssmtp", "ssmtp.conf"] => true,
        ["exim4", "passwd.client"] | ["davfs2", "secrets"] | ["gitlab", "gitlab-secrets.json"] | ["gitlab-runner", "config.toml"] => true,
        _ => false,
    };
    keys.then_some(SYSTEM_KEYS)
}

fn etc_folder(rest: &[&str]) -> bool {
    matches!(
        rest,
        ["ssh" | "krb5" | "krb5kdc" | "security" | "wpa_supplicant" | "ppp" | "ssl" | "pki" | "mysql" | "postfix" | "ssmtp" | "exim4" | "davfs2" | "gitlab" | "gitlab-runner"]
            | ["networkmanager"]
            | ["networkmanager", "system-connections", ..]
            | ["wireguard", ..]
            | ["ipsec.d"]
            | ["ipsec.d", "private", ..]
            | ["swanctl"]
            | ["swanctl", "private", ..]
            | ["ssl", "private", ..]
            | ["pki", "tls" | "ca"]
            | ["pki", "tls" | "ca", "private", ..]
            | ["letsencrypt"]
            | ["letsencrypt", "archive" | "live" | "keys" | "accounts", ..]
            | ["kubernetes"]
            | ["kubernetes", "pki", ..]
            | ["rancher"]
            | ["rancher", "k3s" | "rke2"]
    )
}

fn var(rest: &[&str]) -> Option<Protected> {
    let keys = match rest {
        ["lib", "sss", "db" | "secrets", _, ..] | ["lib", "samba", "private", _, ..] => true,
        ["lib", "krb5kdc", name] | ["kerberos", "krb5kdc", name] => kdc_file(name),
        ["kerberos", "krb5", "user", _, ..] => true,
        ["lib", "kubelet", "pki", _, ..] | ["lib", "etcd", _, ..] => true,
        ["lib", "rancher", "k3s" | "rke2", "server", "token" | "node-token" | "agent-token"] => true,
        ["lib", "rancher", "k3s" | "rke2", "server", "tls" | "cred", _, ..] => true,
        ["snap", "microk8s", _, "credentials", _, ..] => true,
        ["tmp", name] => return cache(name),
        ["mail", _] | ["spool", "mail", _] => return Some(MAIL_SPOOL),
        ["run", rest @ ..] => return run(rest),
        _ => false,
    };
    keys.then_some(SYSTEM_KEYS)
}

fn var_folder(rest: &[&str]) -> bool {
    matches!(
        rest,
        ["lib", "sss"]
            | ["lib", "sss", "db" | "secrets", ..]
            | ["lib", "samba"]
            | ["lib", "samba", "private", ..]
            | ["lib", "krb5kdc"]
            | ["kerberos"]
            | ["kerberos", "krb5kdc"]
            | ["kerberos", "krb5"]
            | ["kerberos", "krb5", "user", ..]
            | ["lib", "kubelet"]
            | ["lib", "kubelet", "pki", ..]
            | ["lib", "etcd", ..]
            | ["lib", "rancher"]
            | ["lib", "rancher", "k3s" | "rke2"]
            | ["lib", "rancher", "k3s" | "rke2", "server"]
            | ["lib", "rancher", "k3s" | "rke2", "server", "tls" | "cred", ..]
            | ["snap", "microk8s"]
            | ["snap", "microk8s", _]
            | ["snap", "microk8s", _, "credentials", ..]
            | ["tmp"]
            | ["mail"]
            | ["spool", "mail"]
            | ["run", "secrets", ..]
    )
}

/// What `/run` holds by name: a container's secrets and a user's Kerberos
/// cache. A tmpfs is not marked, so these are judged only where a mark
/// reaches them.
fn run(rest: &[&str]) -> Option<Protected> {
    match rest {
        ["secrets", _, ..] => Some(SYSTEM_KEYS),
        ["user", _, name] if name.starts_with("krb5cc") => Some(SYSTEM_KEYS),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decide_open_access_on, holds_protected_on, protected_on, Code};
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None }
    }

    /// Every named key, one path each, with something that would be named
    /// by the same arm.
    const KEYS: &[&str] = &[
        "/etc/ssh/ssh_host_rsa_key",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_ecdsa_key",
        "/etc/krb5.keytab",
        "/etc/krb5/admin.keytab",
        "/etc/krb5kdc/stash",
        "/etc/krb5kdc/service.keyfile",
        "/etc/krb5kdc/.k5.EXAMPLE.COM",
        "/var/kerberos/krb5kdc/principal",
        "/var/kerberos/krb5kdc/principal.kadm5",
        "/var/kerberos/krb5kdc/.k5.EXAMPLE.COM",
        "/var/lib/krb5kdc/principal",
        "/var/lib/krb5kdc/.k5.EXAMPLE.COM",
        "/var/kerberos/krb5/user/0/client.keytab",
        "/tmp/krb5cc_0",
        "/tmp/krb5cc_1000_AbC123",
        "/var/tmp/krb5cc_0",
        "/run/user/1000/krb5cc_1000",
        "/var/lib/sss/db/cache_example.com.ldb",
        "/var/lib/sss/secrets/secrets.ldb",
        "/var/lib/samba/private/secrets.tdb",
        "/etc/NetworkManager/system-connections/office.nmconnection",
        "/etc/wpa_supplicant/wpa_supplicant-wlan0.conf",
        "/etc/wireguard/wg0.conf",
        "/etc/ipsec.secrets",
        "/etc/ipsec.d/private/host.key",
        "/etc/swanctl/private/host.pem",
        "/etc/ppp/chap-secrets",
        "/etc/ppp/pap-secrets",
        "/etc/ssl/private/ssl-cert-snakeoil.key",
        "/etc/pki/tls/private/host.key",
        "/etc/pki/CA/private/cakey.pem",
        "/etc/letsencrypt/archive/example.com/privkey1.pem",
        "/etc/letsencrypt/live/example.com/privkey.pem",
        "/etc/letsencrypt/keys/0000_key-certbot.pem",
        "/etc/letsencrypt/accounts/acme-v02.api.letsencrypt.org/directory/x/private_key.json",
        "/etc/kubernetes/admin.conf",
        "/etc/kubernetes/super-admin.conf",
        "/etc/kubernetes/kubelet.conf",
        "/etc/kubernetes/controller-manager.conf",
        "/etc/kubernetes/scheduler.conf",
        "/etc/kubernetes/pki/ca.key",
        "/etc/kubernetes/pki/etcd/server.key",
        "/etc/kubernetes/pki/apiserver.crt",
        "/var/lib/kubelet/pki/kubelet-client-current.pem",
        "/var/lib/etcd/member/snap/db",
        "/etc/rancher/k3s/k3s.yaml",
        "/etc/rancher/rke2/rke2.yaml",
        "/var/lib/rancher/k3s/server/token",
        "/var/lib/rancher/rke2/server/node-token",
        "/var/lib/rancher/k3s/server/agent-token",
        "/var/lib/rancher/k3s/server/tls/server-ca.key",
        "/var/lib/rancher/rke2/server/cred/passwd",
        "/var/snap/microk8s/current/credentials/client.config",
        "/var/snap/microk8s/4321/credentials/known_tokens.csv",
        "/etc/mysql/debian.cnf",
        "/etc/postfix/sasl_passwd",
        "/etc/postfix/sasl_passwd.db",
        "/etc/msmtprc",
        "/etc/ssmtp/ssmtp.conf",
        "/etc/exim4/passwd.client",
        "/etc/davfs2/secrets",
        "/etc/gitlab/gitlab-secrets.json",
        "/etc/gitlab-runner/config.toml",
        "/run/secrets/db_password",
        "/run/secrets/kubernetes.io/serviceaccount/token",
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
    ];

    const ACCOUNTS: &[&str] = &["/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd"];

    const SPOOLS: &[&str] = &["/var/mail/root", "/var/spool/mail/alice"];

    /// Next to a named path and not named: a public half, an account file
    /// that holds no hash, a configuration beside a store, a neighbour name.
    const NOT_NAMED: &[&str] = &[
        "/etc/ssh/ssh_host_rsa_key.pub",
        "/etc/ssh/ssh_host_ed25519_key-cert.pub",
        "/etc/ssh/ssh_host__key",
        "/etc/ssh/ssh_host_rsa_key.bak",
        "/etc/ssh/sshd_config",
        "/etc/ssh/ssh_config",
        "/etc/ssh/moduli",
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow.bak",
        "/etc/shadowx",
        "/etc/gshadow.old",
        "/etc/security/limits.conf",
        "/etc/krb5.conf",
        "/etc/krb5/krb5.conf",
        "/etc/krb5kdc/kdc.conf",
        "/var/kerberos/krb5kdc/kdc.conf",
        "/tmp/krb5.conf",
        "/tmp/krb5cc",
        "/tmp/sub/krb5cc_0",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/openssl.cnf",
        "/etc/pki/tls/certs/host.crt",
        "/etc/wireguard",
        "/etc/wpa_supplicant/wpa_supplicant.service",
        "/etc/ppp/options",
        "/etc/postfix/main.cf",
        "/etc/exim4/exim4.conf",
        "/etc/kubernetes/manifests/kube-apiserver.yaml",
        "/etc/kubernetes/admin.conf.bak",
        "/etc/letsencrypt/renewal/example.com.conf",
        "/etc/letsencrypt/options-ssl-nginx.conf",
        "/var/lib/sss/pipes/nss",
        "/var/lib/sss/mc/passwd",
        "/var/lib/samba/usershares/x",
        "/var/lib/krb5kdc/kdc.conf",
        "/var/lib/kubelet/config.yaml",
        "/var/lib/rancher/k3s/server/manifests/x.yaml",
        "/var/lib/rancher/k3s/data/x",
        "/var/mail",
        "/var/mail/a/b",
        "/var/spool/mail",
        "/var/spool/cron/root",
        "/run/user/1000/bus",
        "/run/user/1000/krb5cc_1000/x",
        "/run/lock/x",
        "/var/log/auth.log",
        "/home/dev/.ssh/id_ed25519.pub",
        "/usr/lib/ssh/ssh_host_rsa_key",
        "/opt/etc/shadow",
        "/etcx/shadow",
    ];

    #[test]
    fn each_named_key_is_a_system_secret_refused_to_a_session() {
        for path in KEYS {
            assert_eq!(protected_on(Platform::Linux, path), Some(SYSTEM_KEYS), "{path}");
        }
        for path in SPOOLS {
            assert_eq!(protected_on(Platform::Linux, path), Some(MAIL_SPOOL), "{path}");
        }
        assert_eq!((MAIL_SPOOL.tier, MAIL_SPOOL.credential), (Tier::Zero, Credential::SystemSecret));
        for path in KEYS.iter().chain(SPOOLS) {
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript] {
                let t = tag(kind);
                let p = protected_on(Platform::Linux, path);
                let d = decide_open_access_on(Platform::Linux, p, Some(&t), &Code::UNKNOWN, &[], false);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path} {kind:?}");
            }
        }
    }

    /// The developer, and any process outside every session, is never
    /// refused: the open is allowed, with the rule noted only for the log.
    #[test]
    fn outside_every_session_nothing_is_refused() {
        for path in KEYS.iter().chain(ACCOUNTS).chain(SPOOLS) {
            let p = protected_on(Platform::Linux, path);
            let d = decide_open_access_on(Platform::Linux, p, None, &Code::UNKNOWN, &[], false);
            assert_eq!(d.would, Verdict::Allow, "{path}");
            let d = decide_open_access_on(Platform::Linux, p, None, &Code::UNKNOWN, &[], true);
            assert_eq!(d.would, Verdict::Allow, "{path} for writing");
        }
    }

    #[test]
    fn the_accounts_are_their_own_class() {
        for path in ACCOUNTS {
            let p = protected_on(Platform::Linux, path);
            assert_eq!(p, Some(SYSTEM_ACCOUNTS), "{path}");
            assert!(is_accounts(p.unwrap()) && is_system(p.unwrap()), "{path}");
        }
        assert_eq!(SYSTEM_ACCOUNTS.tier, Tier::One);
        assert!(!is_accounts(SYSTEM_KEYS) && !is_accounts(MAIL_SPOOL));
        assert!(is_system(SYSTEM_KEYS) && is_system(MAIL_SPOOL) && !is_system(crate::AWS));
    }

    #[test]
    fn neighbours_and_public_halves_are_not_named() {
        for path in NOT_NAMED {
            assert_eq!(protected_on(Platform::Linux, path), None, "{path}");
        }
    }

    /// Case and `..` resolve as every other path does.
    #[test]
    fn a_path_is_read_as_every_other_is() {
        for (given, want) in [
            ("/etc/SSH/ssh_host_RSA_key", SYSTEM_KEYS),
            ("/ETC/Shadow", SYSTEM_ACCOUNTS),
            ("/etc/ssh/../shadow", SYSTEM_ACCOUNTS),
            ("/etc/./ssh//ssh_host_rsa_key", SYSTEM_KEYS),
            ("/tmp/x/../KRB5CC_0", SYSTEM_KEYS),
            ("/home/dev/../../etc/krb5.keytab", SYSTEM_KEYS),
            ("/etc/kubernetes/pki/../admin.conf", SYSTEM_KEYS),
        ] {
            assert_eq!(protected_on(Platform::Linux, given), Some(want), "{given}");
        }
        assert_eq!(protected_on(Platform::Linux, "/etc/ssh/../ssh_host_rsa_key"), None, "a host key is not one level up");
        assert_eq!(protected_on(Platform::Linux, "etc/shadow"), None, "a relative path is none");
    }

    /// Of Linux's places macOS shares only the host keys, the keytab and the
    /// Kerberos caches kept as files.
    #[test]
    fn macos_shares_few_of_linuxs() {
        for path in KEYS.iter().chain(ACCOUNTS).chain(SPOOLS) {
            let shared = path.starts_with("/etc/ssh/ssh_host_") || *path == "/etc/krb5.keytab" || path.contains("/krb5cc_") && !path.starts_with("/run");
            assert_eq!(protected_on(Platform::MacOs, path), shared.then_some(if path.contains("/krb5cc_") { TICKET_CACHE } else { SYSTEM_KEYS }), "{path}");
        }
        for folder in ROOTS.iter().chain(NAMED_ONLY) {
            let temporary = matches!(*folder, "/tmp" | "/var/tmp");
            assert_eq!(holds_protected_on(Platform::MacOs, folder), temporary.then_some(TICKET_CACHE), "{folder}");
        }
    }

    /// T1003, T1558 and T1558.005 on macOS: an account's record with its
    /// password's hash, a keytab and a ticket cache, by either name of their
    /// folder, refused to a session and to nobody else.
    #[test]
    fn macos_secrets_are_refused_to_a_session() {
        use crate::{decide_open_on, Code, Verdict};
        let root_token = model::ProcessToken::for_test(800, 2);
        let session = model::AgentTag { kind: model::AgentKind::ClaudeCode, session: "800.2".into(), root_token, outer: None };
        for (path, want) in [
            ("/private/var/db/dslocal/nodes/Default/users/e2.plist", ACCOUNT_RECORD),
            ("/var/db/dslocal/nodes/default/USERS/root.plist", ACCOUNT_RECORD),
            ("/private/var/db/shadow/hash/ABC", ACCOUNT_RECORD),
            ("/private/var/db/SystemKey", SYSTEM_KEYS),
            ("/private/etc/krb5.keytab", SYSTEM_KEYS),
            ("/etc/ssh/ssh_host_ed25519_key", SYSTEM_KEYS),
            ("/private/var/db/krb5kdc/principal", SYSTEM_KEYS),
            ("/private/etc/kcpassword", SYSTEM_KEYS),
            ("/private/tmp/krb5cc_501", TICKET_CACHE),
            ("/tmp/krb5cc_501_aB3dE9", TICKET_CACHE),
            ("/private/var/folders/ab/c1_x/T/krb5cc_501", TICKET_CACHE),
            ("/var/folders/ab/c1_x/T/krb5ccAb12Cd", TICKET_CACHE),
        ] {
            assert_eq!(protected_on(Platform::MacOs, path), Some(want), "{path}");
            let judged = |agent| decide_open_on(Platform::MacOs, path, agent, &Code::UNKNOWN, &[]);
            assert_eq!((judged(Some(&session)).would, judged(Some(&session)).rule), (Verdict::Deny, Some(RULE)), "{path}");
            assert_eq!((judged(None).would, judged(None).rule), (Verdict::Allow, None), "{path}: `sshd` opens a host key for every caller, so none is recorded");
        }
        for path in [
            "/private/var/db/dslocal/nodes/Default/groups/admin.plist",
            "/private/var/db/dslocal/nodes/Default/users",
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/etc/ssh/sshd_config",
            "/private/tmp/krb5cc",
            "/private/var/folders/ab/c1_x/T/build/krb5cc_501",
            "/private/var/folders/ab/c1_x/T/krb5.conf",
            "/private/var/folders/ab/c1_x/C/krb5cc_501",
            "/private/private/etc/krb5.keytab",
            "/Users/e2/etc/krb5.keytab",
        ] {
            assert_eq!(protected_on(Platform::MacOs, path), None, "{path}");
        }
        for folder in ["/private/var/db/dslocal", "/var/db/dslocal/nodes/Default", "/private/var/db/dslocal/nodes/Default/users", "/etc/ssh", "/private/var/db/krb5kdc", "/private/tmp", "/private/var/tmp", "/private/var/folders/ab/c1_x/T"] {
            assert!(holds_protected_on(Platform::MacOs, folder).is_some_and(is_system), "{folder}");
        }
        // A link made in a temporary folder is everyday work.
        for temporary in ["/private/tmp", "/private/var/folders/ab/c1_x/T"] {
            assert_eq!(crate::credential_folder_on(Platform::MacOs, temporary), None, "{temporary}");
        }
    }

    #[test]
    fn each_root_and_each_folder_between_it_and_a_secret_holds_protected_files() {
        for root in ROOTS {
            assert_eq!(holds_protected_on(Platform::Linux, root), Some(SYSTEM_KEYS), "{root}");
        }
        for folder in [
            "/etc/ssh",
            "/etc/ssl",
            "/etc/ssl/private",
            "/etc/pki",
            "/etc/pki/tls",
            "/etc/pki/tls/private",
            "/etc/pki/CA/private",
            "/etc/NetworkManager",
            "/etc/NetworkManager/system-connections",
            "/etc/letsencrypt",
            "/etc/letsencrypt/live/example.com",
            "/etc/kubernetes",
            "/etc/kubernetes/pki/etcd",
            "/etc/rancher/k3s",
            "/var/lib/rancher/k3s",
            "/var/lib/rancher/k3s/server",
            "/var/lib/rancher/k3s/server/tls",
            "/var/lib/rancher/rke2/server/cred",
            "/var/lib/etcd/member/wal",
            "/var/lib/sss/db",
            "/var/snap/microk8s/current",
            "/var/snap/microk8s/current/credentials",
            "/var/mail",
            "/var/spool/mail",
            "/tmp",
            "/run/secrets",
        ] {
            assert_eq!(holds_protected_on(Platform::Linux, folder), Some(SYSTEM_KEYS), "{folder}");
        }
        for not in [
            "/",
            "/var",
            "/var/lib",
            "/var/log",
            "/var/spool",
            "/etc/apt",
            "/etc/cron.d",
            "/etc/ssh/sshd_config.d",
            "/etc/ssl/certs",
            "/etc/pki/tls/certs",
            "/etc/kubernetes/manifests",
            "/var/lib/rancher/k3s/server/manifests",
            "/var/lib/rancher/k3s/data",
            "/var/lib/sss/pipes",
            "/var/lib/kubelet/plugins",
            "/usr/lib/ssh",
        ] {
            assert_eq!(holds_protected_on(Platform::Linux, not), None, "{not}");
        }
    }

    /// A folder that holds a secret directly is a credential's folder too,
    /// as `~/.aws` is; one that only leads to one is not.
    #[test]
    fn a_folder_of_secrets_is_a_credential_folder() {
        use crate::credential_folder_on;
        for folder in ["/etc", "/etc/ssh", "/etc/kubernetes/pki", "/var/lib/sss/db", "/etc/letsencrypt/live/example.com", "/var/lib/etcd/member", "/tmp", "/var/lib/rancher/k3s/server"] {
            assert_eq!(credential_folder_on(Platform::Linux, folder), Some(SYSTEM_KEYS), "{folder}");
        }
        for folder in ["/etc/apt", "/etc/pki", "/var/lib/sss", "/var/lib/rancher/k3s", "/var/lib/rancher/k3s/data", "/usr/lib/ssh"] {
            assert_eq!(credential_folder_on(Platform::Linux, folder), None, "{folder}");
        }
        for (folder, want) in [
            ("/etc/ssh", Some(SYSTEM_KEYS)),
            ("/private/var/db/dslocal/nodes/Default/users", Some(ACCOUNT_RECORD)),
            ("/private/var/db/dslocal/nodes/Default", None),
            ("/private/var/db/dslocal", None),
            ("/private/var/db", None),
            ("/etc", None),
        ] {
            assert_eq!(credential_folder_on(Platform::MacOs, folder), want, "{folder}");
        }
    }

    /// Everything is judged by components, so a million of them or a
    /// megabyte of one is judged at once and without allocating by it.
    #[test]
    fn a_hostile_path_is_judged_in_bounded_time() {
        let long = format!("/etc/ssh/{}", "a".repeat(1 << 20));
        let deep = format!("/etc{}", "/x".repeat(1_000_000));
        let dots = format!("/etc/ssh{}/ssh_host_rsa_key", "/..".repeat(1_000_000));
        let started = std::time::Instant::now();
        for path in [&long, &deep, &dots] {
            let _ = protected_on(Platform::Linux, path);
            let _ = holds_protected_on(Platform::Linux, path);
        }
        assert_eq!(protected_on(Platform::Linux, &dots), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn the_start_walks_each_root_and_names_what_it_never_walks() {
        assert!(ROOTS.iter().all(|r| r.starts_with('/') && !r.ends_with('/')));
        assert!(ROOTS.iter().all(|r| !NAMED_ONLY.contains(r)), "a folder is walked or named alone, not both");
        assert!(busy("/etc") && !busy("/etc/ssh") && !busy("/var/lib/etcd"));
        assert_eq!(named_only(), NAMED_ONLY);
    }
}
