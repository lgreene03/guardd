//! More of Linux's machine secrets (R-101), looked up after the ones
//! [`super`] names, so that nothing named there changes. All are keys,
//! refused to every session, but a backup of the password files, which is
//! told as they are. Every path is as recalled, unverified.
//!
//! Left out on purpose: a file that mostly holds ordinary settings and only
//! may hold a secret (netplan's, Redis's, Consul's and Nomad's), and apt's
//! and dnf's logins, which the package manager reads when a session runs it.

use super::{Protected, SYSTEM_ACCOUNTS, SYSTEM_KEYS};

/// A place's names from `/`, in lower case: `*` is any one name and `*x` a
/// name ending `x`. `within`: every file below it, at any depth.
struct Place {
    path: &'static [&'static str],
    within: bool,
    what: Protected,
}

const fn at(path: &'static [&'static str]) -> Place {
    Place { path, within: false, what: SYSTEM_KEYS }
}

const fn below(path: &'static [&'static str]) -> Place {
    Place { path, within: true, what: SYSTEM_KEYS }
}

const PLACES: &[Place] = &[
    // The keys a kernel module or a boot loader is signed with.
    at(&["var", "lib", "shim-signed", "mok", "mok.priv"]),
    at(&["var", "lib", "dkms", "mok.key"]),
    below(&["etc", "pki", "akmods", "private"]),
    below(&["etc", "secureboot", "keys"]),
    below(&["var", "lib", "sbctl", "keys"]),
    below(&["usr", "share", "secureboot", "keys"]),
    // Disk keys and systemd's credentials.
    below(&["etc", "cryptsetup-keys.d"]),
    below(&["etc", "luks"]),
    at(&["var", "lib", "systemd", "credential.secret"]),
    below(&["etc", "credstore"]),
    below(&["etc", "credstore.encrypted"]),
    // Containers and clusters.
    at(&["etc", "docker", "key.json"]),
    below(&["var", "lib", "docker", "swarm"]),
    at(&["var", "lib", "kubelet", "config.json"]),
    at(&["var", "lib", "kubelet", "kubeconfig"]),
    at(&["etc", "kubernetes", "azure.json"]),
    at(&["etc", "rancher", "node", "password"]),
    at(&["etc", "rancher", "k3s", "registries.yaml"]),
    at(&["etc", "rancher", "rke2", "registries.yaml"]),
    below(&["var", "lib", "rancher", "k3s", "server", "db"]),
    below(&["var", "lib", "rancher", "rke2", "server", "db"]),
    at(&["var", "lib", "rancher", "k3s", "agent", "*.key"]),
    at(&["var", "lib", "rancher", "k3s", "agent", "*.kubeconfig"]),
    at(&["var", "lib", "rancher", "rke2", "agent", "*.key"]),
    at(&["var", "lib", "rancher", "rke2", "agent", "*.kubeconfig"]),
    below(&["var", "lib", "k0s", "pki"]),
    below(&["var", "lib", "minikube", "certs"]),
    below(&["etc", "pve", "priv"]),
    below(&["etc", "libvirt", "secrets"]),
    at(&["etc", "ceph", "*.keyring"]),
    // Networks.
    at(&["etc", "openvpn", "*.key"]),
    at(&["etc", "openvpn", "server", "*.key"]),
    at(&["etc", "openvpn", "client", "*.key"]),
    at(&["etc", "stunnel", "stunnel.pem"]),
    at(&["etc", "xl2tpd", "l2tp-secrets"]),
    at(&["etc", "racoon", "psk.txt"]),
    at(&["etc", "cloudflared", "*.json"]),
    at(&["etc", "cloudflared", "cert.pem"]),
    at(&["var", "lib", "tailscale", "tailscaled.state"]),
    at(&["var", "lib", "zerotier-one", "identity.secret"]),
    at(&["var", "lib", "zerotier-one", "authtoken.secret"]),
    at(&["var", "lib", "iwd", "*.psk"]),
    at(&["var", "lib", "iwd", "*.8021x"]),
    at(&["var", "lib", "bluetooth", "*", "*", "info"]),
    at(&["etc", "bind", "rndc.key"]),
    at(&["etc", "rndc.key"]),
    // Sign-in and directories.
    at(&["etc", "sssd", "sssd.conf"]),
    at(&["etc", "sssd", "conf.d", "*.conf"]),
    at(&["etc", "nslcd.conf"]),
    at(&["etc", "ldap.secret"]),
    at(&["etc", "pam_ldap.secret"]),
    at(&["etc", "libnss-ldap.secret"]),
    at(&["etc", "duo", "login_duo.conf"]),
    at(&["etc", "duo", "pam_duo.conf"]),
    at(&["etc", "samba", "smbpasswd"]),
    at(&["etc", "samba", "credentials"]),
    at(&["etc", "cifs-credentials"]),
    // Fleet tools, whose key speaks for the machine.
    below(&["etc", "salt", "pki"]),
    below(&["etc", "puppetlabs", "puppet", "ssl", "private_keys"]),
    at(&["etc", "chef", "*.pem"]),
    at(&["var", "lib", "amazon", "ssm", "vault", "store", "registrationkey"]),
    at(&["var", "lib", "waagent", "*.prv"]),
    at(&["var", "lib", "cloud", "instances", "*", "user-data.txt"]),
    at(&["var", "lib", "cloud", "instances", "*", "user-data.txt.i"]),
    // Services.
    below(&["var", "lib", "jenkins", "secrets"]),
    at(&["var", "lib", "jenkins", "credentials.xml"]),
    at(&["var", "lib", "jenkins", "secret.key"]),
    at(&["var", "lib", "rabbitmq", ".erlang.cookie"]),
    below(&["opt", "vault", "data"]),
    below(&["opt", "vault", "tls"]),
    below(&["etc", "dovecot", "private"]),
    below(&["etc", "opendkim", "keys"]),
    below(&["etc", "dkimkeys"]),
    at(&["etc", "postfix", "sasl", "sasl_passwd"]),
    at(&["etc", "postfix", "sasl", "sasl_passwd.db"]),
    at(&["etc", "traefik", "acme.json"]),
    at(&["etc", "boto.cfg"]),
    // The password files' nightly copies.
    Place { path: &["var", "backups", "shadow.bak"], within: false, what: SYSTEM_ACCOUNTS },
    Place { path: &["var", "backups", "gshadow.bak"], within: false, what: SYSTEM_ACCOUNTS },
];

/// Folders too wide to be a secret's own, which only lead to one.
const WIDE: &[&[&str]] = &[&[], &["etc"], &["opt"], &["usr"], &["usr", "share"], &["var"], &["var", "lib"]];

fn named(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(end) => name.len() > end.len() && name.ends_with(end) || end.is_empty(),
        None => pattern == name,
    }
}

fn all_named(pattern: &[&str], parts: &[&str]) -> bool {
    pattern.len() == parts.len() && pattern.iter().zip(parts).all(|(p, n)| named(p, n))
}

/// The file at `parts`, a path's components.
pub(super) fn file(parts: &[&str]) -> Option<Protected> {
    PLACES
        .iter()
        .find(|p| {
            let n = p.path.len();
            if p.within { parts.len() > n && all_named(p.path, &parts[..n]) } else { all_named(p.path, parts) }
        })
        .map(|p| p.what)
}

/// Whether `parts` is a folder that holds such a file directly.
pub(super) fn holds_one(parts: &[&str]) -> bool {
    !WIDE.contains(&parts)
        && PLACES.iter().any(|p| {
            let n = p.path.len();
            if p.within { parts.len() >= n && all_named(p.path, &parts[..n]) } else { all_named(&p.path[..n - 1], parts) }
        })
}

/// Whether `parts` is a folder that holds such a file or leads to one.
pub(super) fn folder(parts: &[&str]) -> bool {
    !WIDE.contains(&parts) && (holds_one(parts) || PLACES.iter().any(|p| parts.len() < p.path.len() && all_named(&p.path[..parts.len()], parts)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::ROOTS;
    use crate::{credential_folder_on, holds_protected_on, protected_on, Platform};

    fn example(p: &Place) -> String {
        let names: Vec<String> = p.path.iter().map(|n| n.replace('*', "x")).collect();
        format!("/{}{}", names.join("/"), if p.within { "/a/b" } else { "" })
    }

    #[test]
    fn each_place_is_named_on_linux_alone() {
        for p in PLACES {
            let path = example(p);
            assert_eq!(protected_on(Platform::Linux, &path), Some(p.what), "{path}");
            assert_eq!(protected_on(Platform::Linux, &path.to_uppercase()), Some(p.what), "{path} in capitals");
            assert_eq!(protected_on(Platform::MacOs, &path), None, "{path}");
            assert!(p.path.iter().all(|n| !n.bytes().any(|b| b.is_ascii_uppercase())), "{path}: names are in lower case");
        }
    }

    /// The start's walk reaches each, so that a hard link to it is known.
    #[test]
    fn each_place_is_below_a_root_the_walk_enters() {
        for p in PLACES {
            let path = example(p);
            let root = ROOTS.iter().filter(|r| path.starts_with(&format!("{r}/"))).max_by_key(|r| r.len()).unwrap_or_else(|| panic!("{path} is below no root"));
            let mut folder = path.rsplit_once('/').unwrap().0;
            assert_eq!(credential_folder_on(Platform::Linux, folder), Some(SYSTEM_KEYS), "{folder}");
            while folder.len() > root.len() {
                assert_eq!(holds_protected_on(Platform::Linux, folder), Some(SYSTEM_KEYS), "{folder}");
                folder = folder.rsplit_once('/').unwrap().0;
            }
        }
    }

    #[test]
    fn a_neighbour_is_not_named() {
        for path in [
            "/etc/docker/daemon.json",
            "/etc/openvpn/server.conf",
            "/etc/openvpn/server/ca.crt",
            "/etc/cloudflared/config.yml",
            "/etc/sssd/sssd.conf.bak",
            "/etc/ceph/ceph.conf",
            "/etc/ceph/.keyring",
            "/etc/netplan/01-netcfg.yaml",
            "/etc/apt/auth.conf",
            "/etc/salt/minion",
            "/var/lib/docker/overlay2/x/diff/etc/shadow",
            "/var/lib/dkms/mok.pub",
            "/var/lib/jenkins/config.xml",
            "/var/lib/cloud/instances/i-1/cloud-config.txt",
            "/var/lib/kubelet/config.yaml",
            "/var/backups/dpkg.status.0",
            "/opt/vault/bin/vault",
            "/home/dev/etc/luks/x",
        ] {
            assert_eq!(protected_on(Platform::Linux, path), None, "{path}");
        }
        for folder in ["/", "/usr", "/usr/share", "/var/lib", "/opt", "/etc/apt", "/var/lib/docker/overlay2", "/var/lib/jenkins/jobs", "/etc/openvpn/easy-rsa"] {
            assert_eq!(holds_protected_on(Platform::Linux, folder), None, "{folder}");
        }
    }
}
