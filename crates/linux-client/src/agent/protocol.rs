//! The SSH agent protocol, as far as the proxy reads it, and what a
//! session's `ssh` may ask: the policy crate's `policy::agent`, which
//! macOS's proxy judges each message by too, so that both platforms judge
//! by one engine.

pub use policy::agent::*;

/// The shared module's messages as OpenSSH's `ssh` builds them, for this
/// proxy's tests.
#[cfg(test)]
pub mod tests {
    pub use policy::agent::build::*;
}
