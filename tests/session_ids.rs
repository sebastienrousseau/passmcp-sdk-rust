// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Session identifiers must not be guessable from one another.
//! Unix only: elsewhere sessions fail closed (see transports_oauth).
#![cfg(unix)]

use passmcp_sdk::{
    client::McpClient,
    http::{HttpServerHandler, HttpTransport},
    server::McpServer,
    types::REVISION_2025_11_25,
};

fn issue_session(handler: &mut HttpServerHandler<'_>) -> String {
    let mut tr = HttpTransport::new("https://mcp.example.com/mcp", handler);
    {
        let mut cli = McpClient::new(&mut tr);
        cli.connect().expect("session initialize");
    }
    tr.session_id().expect("session id issued").to_string()
}

fn random_part(sid: &str) -> &str {
    sid.strip_prefix("sess-").expect("sess- prefix")
}

#[test]
fn session_ids_carry_128_random_bits() {
    let srv = McpServer::new("sess", "0.0.10").with_revision(REVISION_2025_11_25);
    let mut handler = HttpServerHandler::new(&srv).with_sessions(true);
    let a = issue_session(&mut handler);
    let b = issue_session(&mut handler);

    for sid in [&a, &b] {
        let hex = random_part(sid);
        assert_eq!(hex.len(), 32, "{sid}: want 128 bits as 32 hex digits");
        assert!(hex.bytes().all(|c| c.is_ascii_hexdigit()), "{sid}");
    }
    assert_ne!(a, b);
    let na = u128::from_str_radix(random_part(&a), 16).expect("hex");
    let nb = u128::from_str_radix(random_part(&b), 16).expect("hex");
    assert!(
        nb.abs_diff(na) > 1 << 32,
        "consecutive session ids are close together: {a} then {b}"
    );
}
