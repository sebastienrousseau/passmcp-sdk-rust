// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! `Authorization` and `WWW-Authenticate` values come from the other side
//! of the connection: one whose eighth byte falls inside a multi-byte
//! character must be refused, never panic.

use passmcp_sdk::{
    http::{HttpRequest, HttpServerHandler},
    oauth::BearerChallenge,
    server::McpServer,
};

// "Bearer" then 'é' (two bytes, 6..8): byte 7 is not a char boundary.
const SPLIT_PREFIX: &str = "Bearer\u{e9}token";

#[test]
fn challenge_split_inside_a_character_is_an_error() {
    assert!(BearerChallenge::parse(SPLIT_PREFIX).is_err());
    // The libFuzzer input that found it.
    assert!(BearerChallenge::parse("\0\n\0)\u{498}\u{6d8}\u{8}").is_err());
}

#[test]
fn authorization_split_inside_a_character_is_401() {
    let srv = McpServer::new("auth", "0.0.11");
    let mut handler = HttpServerHandler::new(&srv)
        .with_bearer_auth(|tok| tok == "token", "https://rs.example/.well-known/x");
    let req = HttpRequest::post("/mcp", b"{}".to_vec()).with_header("Authorization", SPLIT_PREFIX);
    assert_eq!(handler.handle(&req).status, 401);
}
