// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Replays every input a fuzz target once failed on, under the same
//! property the target checks, so `cargo test` (and `make check`) catch a
//! regression without a nightly toolchain or cargo-fuzz installed. Inputs
//! live in `testdata/fuzz/<target>/`, named as libFuzzer saved them.

use std::fs;
use std::path::Path;

use passmcp_sdk::oauth::BearerChallenge;

fn inputs(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/fuzz")
        .join(target);
    let mut out: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| {
            let path = entry.expect("dir entry").path();
            let name = path
                .file_name()
                .expect("name")
                .to_string_lossy()
                .into_owned();
            (name, fs::read(&path).expect("read input"))
        })
        .collect();
    out.sort();
    assert!(!out.is_empty(), "no inputs in {}", dir.display());
    out
}

/// fuzz/fuzz_targets/www_authenticate.rs: parsing never panics, and an
/// accepted challenge formats to a value that parses back the same.
#[test]
fn www_authenticate_inputs_round_trip() {
    for (name, bytes) in inputs("www_authenticate") {
        // libFuzzer hands `&str` targets only valid UTF-8.
        let Ok(header) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if let Ok(challenge) = BearerChallenge::parse(header) {
            let again = BearerChallenge::parse(&challenge.header_value())
                .unwrap_or_else(|_| panic!("{name}: formatted challenge fails to parse"));
            assert_eq!(again, challenge, "{name}");
        }
    }
}

/// RFC 6749 Appendix A, which RFC 6750 section 3 uses for these
/// attributes: `error` and `error_description` are `1*NQSCHAR` and a
/// scope token is `1*NQCHAR`, so an empty value is not a value. The
/// parser reads it as absent, as the formatter writes it.
#[test]
fn empty_challenge_parameters_are_absent() {
    let parsed = BearerChallenge::parse(
        r#"Bearer error="", error_description="", scope="", resource_metadata="""#,
    )
    .expect("parses");
    assert_eq!(parsed, BearerChallenge::default());
}
