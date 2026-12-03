// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Bytes from the operating system's random source, and nothing weaker.
//!
//! `getrandom` reaches the platform's CSPRNG (`getrandom(2)`,
//! `getentropy`, `ProcessPrng` on Windows, and so on). When it fails the
//! functions return an error rather than fall back to a weaker seed: a
//! session ID or PKCE verifier must never be guessable.

use crate::types::SdkError;

/// Fills `buf` from the operating system's random source.
#[cfg(not(all(target_family = "wasm", any(target_os = "unknown", target_os = "none"))))]
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), SdkError> {
    getrandom::fill(buf).map_err(|err| unavailable(&err))
}

/// Bare `wasm32-unknown-unknown` has no OS source to reach.
#[cfg(all(target_family = "wasm", any(target_os = "unknown", target_os = "none")))]
pub(crate) fn fill(_buf: &mut [u8]) -> Result<(), SdkError> {
    Err(unavailable(&"no source on this target"))
}

fn unavailable(err: &dyn std::fmt::Display) -> SdkError {
    SdkError::Transport(format!("no operating-system random source: {err}"))
}

/// Returns `n` random bytes from the operating system, hex-encoded.
pub(crate) fn hex(n: usize) -> Result<String, SdkError> {
    let mut buf = vec![0u8; n];
    fill(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_failure_is_an_error() {
        let err = unavailable(&"test");
        assert!(err
            .to_string()
            .contains("no operating-system random source"));
    }

    #[test]
    fn hex_draws_fresh_bytes() {
        let a = hex(16).expect("os rng");
        let b = hex(16).expect("os rng");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}
