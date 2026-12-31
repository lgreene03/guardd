//! The stand-in provider: fabricated credentials from fresh randomness,
//! with no network call. It is never handed the store's secret.

use std::fmt::Write;

use broker_wire::socket::Issued;
use policy::broker::Scope;

use crate::{Issuer, NotIssued};

/// What every fabricated secret starts with.
pub const STAND_IN_PREFIX: &str = "guard-stand-in-";

pub struct StandIn;

impl Issuer for StandIn {
    fn mint(&self, scope: &Scope) -> Result<Issued, NotIssued> {
        match scope {
            Scope::GitHub(_) => Ok(Issued::GitHub { token: fabricated()? }),
            Scope::Aws(_) => Ok(Issued::Aws { access_key_id: fabricated()?, secret_access_key: fabricated()?, session_token: fabricated()? }),
            Scope::Ssh(_) => Err(NotIssued),
        }
    }
}

/// The prefix and 32 hex characters from 16 fresh random bytes.
fn fabricated() -> Result<String, NotIssued> {
    let mut bytes = [0u8; 16];
    // SAFETY: `bytes` is writable for its whole length, within the 256
    // bytes getentropy allows in one call.
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(NotIssued);
    }
    // Room for all of it at once, so that growing leaves no part behind.
    let mut s = String::with_capacity(STAND_IN_PREFIX.len() + 2 * bytes.len());
    s.push_str(STAND_IN_PREFIX);
    for b in bytes {
        write!(s, "{b:02x}").map_err(|_| NotIssued)?;
    }
    Ok(s)
}
