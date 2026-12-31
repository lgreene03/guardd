//! Remote logins, told (proposed R-025): every OpenSSH login and logout,
//! successful or refused, recorded with its account and source address
//! from Endpoint Security's notifications. Guard
//! cannot tell the developer's own login from one made with a stolen key
//! or password, so it tells every one. A notification cannot be refused,
//! and nothing here changes what is enforced: no session starts at a login.
//!
//! The result and address codes are those of the macOS 13 SDK's
//! `es_openssh_login_result_type_t` and `es_address_type_t`, as
//! `endpoint-sec-sys` 0.6.2 carries them.

use std::collections::VecDeque;
use std::net::IpAddr;

use model::Verdict;

use crate::Decision;

/// The rule a login's record cites. Proposed after the network layer's
/// proposed R-023 and the exposed listeners' R-024.
pub const RULE: &str = "R-025";

/// Every login and logout is recorded, never refused.
pub const TOLD: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a remote login or logout, told",
};

/// The most pairs of account and place [`Places`] remembers.
const MAX_PLACES: usize = 256;

/// The accounts signed in to and where from, so that the developer is
/// notified of the first sign-in from a place and not of every one: a login
/// from a new place is what a stolen key or password looks like.
#[derive(Debug, Default)]
pub struct Places(VecDeque<(String, String)>);

impl Places {
    /// Whether a sign-in to `user` from `source` is the first from there. Past
    /// [`MAX_PLACES`] the one longest unused is forgotten, and told again.
    pub fn first(&mut self, user: &str, source: &str) -> bool {
        let key = (user.to_owned(), place(source));
        let known = self.0.iter().position(|k| *k == key).and_then(|at| self.0.remove(at));
        if self.0.len() >= MAX_PLACES {
            self.0.pop_front();
        }
        self.0.push_back(key);
        known.is_none()
    }
}

/// The place an address stands for: itself, or for IPv6 its network's first
/// 64 bits, since a machine changes the rest from day to day.
fn place(source: &str) -> String {
    match source.split('%').next().unwrap_or_default().parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V6(a)) if !a.is_loopback() => a.segments()[..4].iter().map(|s| format!("{s:x}:")).collect(),
        Ok(a) => a.to_string(),
        Err(_) => source.to_owned(),
    }
}

/// What became of an OpenSSH login, by its result code.
pub fn result_name(code: u32) -> &'static str {
    match code {
        0 => "exceed_maxtries",
        1 => "root_denied",
        2 => "auth_success",
        3 => "auth_fail_none",
        4 => "auth_fail_passwd",
        5 => "auth_fail_kbdint",
        6 => "auth_fail_pubkey",
        7 => "auth_fail_hostbased",
        8 => "auth_fail_gssapi",
        9 => "invalid_user",
        _ => "unknown",
    }
}

/// What kind of address a login came from, by its code.
pub fn address_kind(code: u32) -> &'static str {
    match code {
        0 => "none",
        1 => "ipv4",
        2 => "ipv6",
        3 => "named_socket",
        _ => "unknown",
    }
}

/// A login's result in words, for the line `guardd` prints.
pub fn says(success: bool, result: &str) -> &'static str {
    match (success, result) {
        (_, "logout") => "logged out",
        (true, _) => "logged in",
        (false, "invalid_user") => "refused: no such account",
        (false, "root_denied") => "refused: root may not log in",
        (false, "exceed_maxtries") => "refused: too many tries",
        (false, _) => "refused",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_login_is_told_never_refused() {
        assert_eq!((TOLD.would, TOLD.rule), (Verdict::Log, Some("R-025")));
    }

    #[test]
    fn a_place_is_new_once_for_each_account() {
        let mut p = Places::default();
        for (user, source, first) in [
            ("dev", "192.0.2.7", true),
            ("dev", "192.0.2.7", false),
            ("dev", "::ffff:192.0.2.7", false),
            ("dev", "192.0.2.8", true),
            ("root", "192.0.2.7", true),
            ("dev", "2001:db8:1:2:aaaa::1", true),
            ("dev", "2001:db8:1:2:bbbb::9", false),
            ("dev", "2001:db8:1:3:aaaa::1", true),
            ("dev", "fe80::1%en0", true),
            ("dev", "fe80::2%en0", false),
            ("dev", "::1", true),
            ("dev", "127.0.0.1", true),
            ("dev", "laptop.example", true),
            ("dev", "laptop.example", false),
            ("dev", "", true),
        ] {
            assert_eq!(p.first(user, source), first, "{user} {source}");
        }
        for i in 0..2 * MAX_PLACES {
            assert!(p.first("dev", &format!("host{i}")));
        }
        assert_eq!(p.0.len(), MAX_PLACES);
    }

    /// The codes as the SDK numbers them (`endpoint-sec-sys` 0.6.2,
    /// `message.rs` and `types.rs`).
    #[test]
    fn result_and_address_codes_are_named() {
        assert_eq!(result_name(2), "auth_success");
        assert_eq!(result_name(4), "auth_fail_passwd");
        assert_eq!(result_name(6), "auth_fail_pubkey");
        assert_eq!(result_name(9), "invalid_user");
        assert_eq!(result_name(10), "unknown");
        assert_eq!((address_kind(1), address_kind(2), address_kind(3), address_kind(0)), ("ipv4", "ipv6", "named_socket", "none"));
        assert_eq!(says(true, "auth_success"), "logged in");
        assert_eq!(says(false, "auth_fail_passwd"), "refused");
        assert_eq!(says(false, "invalid_user"), "refused: no such account");
        assert_eq!(says(true, "logout"), "logged out");
    }
}
