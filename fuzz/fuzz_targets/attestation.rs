// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Any bytes as a passmcp attestation statement: offline parsing and
//! validation never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use passmcp_sdk::attestation::Statement;

fuzz_target!(|data: &[u8]| {
    let _ = Statement::parse(data);
});
