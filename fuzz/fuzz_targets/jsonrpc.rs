// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Any bytes into the JSON-RPC dispatcher, before and after a client opens
//! the handshake era: no input may panic, and every request with an id
//! gets a response that is itself JSON.

#![no_main]

use libfuzzer_sys::fuzz_target;
use passmcp_sdk::{server::McpServer, types::Tool};

fn server() -> McpServer {
    let mut srv = McpServer::new("fuzz", "0.0.0");
    srv.register_tool(Tool::read_only("echo", "Echo its arguments"), |args| {
        Ok(format!("{args:?}"))
    });
    srv
}

fuzz_target!(|data: &[u8]| {
    let srv = server();
    for _ in 0..2 {
        if let Some(out) = srv.handle_json(data) {
            assert!(
                serde_json::from_slice::<serde_json::Value>(&out).is_ok(),
                "response is not JSON"
            );
        }
        srv.handle_json(br#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}"#);
    }
});
