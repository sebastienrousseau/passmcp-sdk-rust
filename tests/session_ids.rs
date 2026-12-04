// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Session identifiers must not be guessable from one another.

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

    // Failure messages name the session by position, never by value: a
    // session id is a bearer credential and must not reach test logs.
    for (n, sid) in [&a, &b].into_iter().enumerate() {
        let hex = random_part(sid);
        assert_eq!(hex.len(), 32, "session {n}: want 128 bits as 32 hex digits");
        assert!(
            hex.bytes().all(|c| c.is_ascii_hexdigit()),
            "session {n}: random part is not all hex digits"
        );
    }
    assert!(a != b, "two sessions were issued the same id");
    let na = u128::from_str_radix(random_part(&a), 16).expect("hex");
    let nb = u128::from_str_radix(random_part(&b), 16).expect("hex");
    assert!(
        nb.abs_diff(na) > 1 << 32,
        "consecutive session ids are within 2^32 of each other"
    );
}
