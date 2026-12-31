//! Secrets wiped from this process's memory once used, where the buffer is
//! its own. What another crate copies while it opens, reads or writes one is
//! freed as that crate frees it.

use std::ops::Deref;
use std::sync::atomic::{Ordering, compiler_fence};

use broker_wire::socket::{Answer, Issued};
use control::broker_store::{Credential, Store};
use policy::broker::Provider;

/// Every byte `s` has room for, made zero; its length is kept. Written so
/// that the compiler may not leave it out as a write nothing reads.
pub(crate) fn wipe(s: &mut String) {
    // SAFETY: every byte becomes zero, which is UTF-8.
    let bytes = unsafe { s.as_mut_vec() };
    for b in bytes.iter_mut() {
        // SAFETY: a byte of this buffer, borrowed for the write.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    for b in bytes.spare_capacity_mut() {
        // SAFETY: as above; a byte not yet written may be written.
        unsafe { std::ptr::write_volatile(b.as_mut_ptr(), 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A credential opened from the store, its secret wiped when it is dropped.
/// It has no `Clone`, so no copy is left behind.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened(Credential);

impl Opened {
    /// `store`'s one credential for `provider`; every other is wiped.
    pub fn one_for(store: Store, provider: Provider) -> Option<Opened> {
        let mut found = None;
        for c in store.credentials.into_iter().map(Opened::from).collect::<Vec<_>>() {
            if found.is_none() && c.provider() == Some(provider) {
                found = Some(c);
            }
        }
        found
    }
}

impl From<Credential> for Opened {
    fn from(c: Credential) -> Opened {
        Opened(c)
    }
}

impl Deref for Opened {
    type Target = Credential;
    fn deref(&self) -> &Credential {
        &self.0
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        wipe(&mut self.0.secret);
    }
}

/// An answer, whatever it issued wiped when it is dropped.
pub(crate) struct Spent(pub Answer);

impl Drop for Spent {
    fn drop(&mut self) {
        if let Answer::Granted { issued, .. } = &mut self.0 {
            match issued {
                Issued::GitHub { token } => wipe(token),
                Issued::Aws { access_key_id, secret_access_key, session_token } => [access_key_id, secret_access_key, session_token].into_iter().for_each(wipe),
            }
        }
    }
}

/// An allocator that looks, on the thread that asks, for a secret in each
/// block as it is freed: memory a test may still read, where a freed one is
/// not.
#[cfg(test)]
pub(crate) mod freed {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    struct Looking;

    #[global_allocator]
    static LOOKING: Looking = Looking;

    thread_local! {
        static FOR: Cell<&'static [u8]> = const { Cell::new(&[]) };
        static SEEN: Cell<usize> = const { Cell::new(0) };
    }

    // SAFETY: the system allocator's own calls. A block is zeroed when made,
    // so all of it may be read when it is freed. `realloc` is the trait's
    // own, which makes, copies and frees through these.
    unsafe impl GlobalAlloc for Looking {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            // SAFETY: the caller's own promise.
            unsafe { System.alloc_zeroed(l) }
        }

        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let secret = FOR.try_with(Cell::get).unwrap_or(&[]);
            if !secret.is_empty() {
                // SAFETY: `l.size()` bytes at `p`, initialised, not yet freed.
                let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
                if block.windows(secret.len()).any(|w| w == secret) {
                    let _ = SEEN.try_with(|s| s.set(s.get() + 1));
                }
            }
            // SAFETY: the caller's own promise.
            unsafe { System.dealloc(p, l) }
        }
    }

    /// How many blocks this thread frees during `f` with `secret` in them.
    pub fn holding(secret: &'static str, f: impl FnOnce()) -> usize {
        SEEN.set(0);
        FOR.set(secret.as_bytes());
        f();
        FOR.set(&[]);
        SEEN.get()
    }
}

#[cfg(test)]
mod tests {
    use policy::broker::{AwsScope, GitHubScope, Scope};

    use super::*;

    const SECRET: &str = "DECOY-WIPED-SECRET";

    fn credential(label: &str, move_in: Scope) -> Credential {
        // Room left after it, so the spare part is looked at too.
        let mut secret = String::with_capacity(100);
        secret.push_str(SECRET);
        Credential { label: label.into(), secret, owner_uid: Some(501), owner_guid: None, move_in: Some(move_in) }
    }

    fn github(label: &str) -> Credential {
        credential(label, Scope::GitHub(GitHubScope { repositories: vec!["a/b".into()], permissions: vec!["contents:read".into()] }))
    }

    fn aws() -> Credential {
        credential("aws", Scope::Aws(AwsScope { role: "r".into(), session_policy: None }))
    }

    #[test]
    fn a_secret_freed_unwiped_is_seen_by_these_tests() {
        assert_eq!(freed::holding(SECRET, || drop(github("a"))), 1);
    }

    #[test]
    fn every_byte_is_wiped_past_the_end_too() {
        let mut s = String::from("a secret longer than what is left of it");
        s.truncate(1);
        wipe(&mut s);
        assert_eq!(s, "\0");
        let seen = freed::holding("secret longer", move || drop(s));
        assert_eq!(seen, 0);
    }

    #[test]
    fn an_opened_store_leaves_no_secret_whether_or_not_it_was_the_one_asked_for() {
        for (provider, label) in [(Provider::Aws, Some("aws")), (Provider::GitHub, Some("first")), (Provider::Ssh, None)] {
            let store = Store { credentials: vec![github("first"), aws(), github("second")], ..Store::default() };
            let seen = freed::holding(SECRET, || {
                let c = Opened::one_for(store, provider);
                assert_eq!(c.as_ref().map(|c| (c.label.as_str(), c.secret.as_str())), label.map(|l| (l, SECRET)));
            });
            assert_eq!(seen, 0, "{provider:?}");
        }
    }

    #[test]
    fn what_was_issued_is_wiped_with_its_answer() {
        let expires_unix = broker_wire::Expiry::new(1_900_000_000).unwrap();
        for issued in [
            Issued::GitHub { token: SECRET.into() },
            Issued::Aws { access_key_id: SECRET.into(), secret_access_key: SECRET.into(), session_token: SECRET.into() },
        ] {
            assert_eq!(freed::holding(SECRET, || drop(Spent(Answer::Granted { issued, expires_unix }))), 0);
        }
    }
    /// A string that grows leaves its shorter self behind, freed as it is.
    #[test]
    fn a_stand_in_leaves_no_part_of_itself_as_it_is_made() {
        use crate::{Issuer, STAND_IN_PREFIX, StandIn};
        let scope = Scope::Aws(AwsScope { role: "r".into(), session_policy: None });
        let expires_unix = broker_wire::Expiry::new(1_900_000_000).unwrap();
        let seen = freed::holding(STAND_IN_PREFIX, || drop(Spent(Answer::Granted { issued: StandIn.mint(&scope).unwrap(), expires_unix })));
        assert_eq!(seen, 0);
    }
}
