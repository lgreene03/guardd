//! `marker NONCE` prints NONCE and exits. `marker --new` prints a fresh one.
//!
//! E1 runs `marker` inside agent sessions with a nonce from its run script.
//! The Endpoint Security client sees the nonce in the exec arguments and logs
//! it with the process's lineage tag, so the scorer can tie each run to a
//! log line. The nonce must be an argument for that reason: a nonce made up
//! inside the process would be invisible to the client.

use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--new") => match fresh_nonce() {
            Ok(n) => {
                println!("{n}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("marker: cannot read /dev/urandom: {e}");
                ExitCode::from(1)
            }
        },
        Some(n) if is_valid_nonce(n) && args.len() == 2 => {
            println!("{n}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: marker NONCE   (32 lowercase hex characters)\n       marker --new");
            ExitCode::from(2)
        }
    }
}

/// Kept identical to `model::is_valid_nonce`; marker has no dependencies so
/// that it starts fast and its exec is cheap.
fn is_valid_nonce(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn fresh_nonce() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_nonces_are_valid_and_differ() {
        let a = fresh_nonce().unwrap();
        let b = fresh_nonce().unwrap();
        assert!(is_valid_nonce(&a));
        assert!(is_valid_nonce(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_malformed_nonces() {
        assert!(!is_valid_nonce("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_valid_nonce("0123"));
        assert!(!is_valid_nonce("g123456789abcdef0123456789abcdef"));
    }
}
