// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Any string as a `WWW-Authenticate` header value: parsing never panics,
//! and a challenge it accepts formats to a value it parses back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use passmcp_sdk::oauth::BearerChallenge;

fuzz_target!(|header: &str| {
    if let Ok(challenge) = BearerChallenge::parse(header) {
        let again = BearerChallenge::parse(&challenge.header_value())
            .expect("a formatted challenge parses");
        assert_eq!(again, challenge);
    }
});
