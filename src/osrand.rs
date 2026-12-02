// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Bytes from the operating system's random source, and nothing weaker.
//!
//! The crate forbids `unsafe` and carries no RNG dependency, so the only
//! source it can reach is the `/dev/urandom` device. Where that device is
//! missing the functions fail rather than fall back to a weaker seed: a
//! session ID or PKCE verifier must never be guessable.

use std::io::Read;
use std::path::Path;

use crate::types::SdkError;

const DEVICE: &str = "/dev/urandom";

/// Fills `buf` from the operating system's random source.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), SdkError> {
    fill_from(Path::new(DEVICE), buf)
}

fn fill_from(device: &Path, buf: &mut [u8]) -> Result<(), SdkError> {
    std::fs::File::open(device)
        .and_then(|mut file| file.read_exact(buf))
        .map_err(|err| {
            SdkError::Transport(format!(
                "no operating-system random source at {}: {err}",
                device.display()
            ))
        })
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
    fn missing_device_fails_closed() {
        let mut buf = [0u8; 32];
        let err = fill_from(Path::new("/nonexistent/urandom"), &mut buf).unwrap_err();
        assert!(err
            .to_string()
            .contains("no operating-system random source"));
        assert_eq!(buf, [0u8; 32], "nothing written on failure");
    }

    #[cfg(unix)]
    #[test]
    fn hex_draws_fresh_bytes() {
        let a = hex(16).expect("urandom");
        let b = hex(16).expect("urandom");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}
