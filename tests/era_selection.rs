// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! How a dual-era `2026-07-28` server tells a request's revision apart
//! (versioning, "Backward Compatibility with Initialization-Based
//! Versions"): legacy semantics only after the client opens with
//! `initialize`, and on HTTP from the `MCP-Protocol-Version` header.

use passmcp_sdk::{
    client::McpClient,
    http::{HttpRequest, HttpServerHandler, HttpTransport, HEADER_PROTOCOL_VERSION},
    server::McpServer,
    types::{Tool, CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS},
};
use serde_json::{json, Value};

fn server() -> McpServer {
    let mut srv = McpServer::new("era", "0.0.11");
    srv.register_tool(Tool::read_only("health", "Read-only probe"), |_| {
        Ok("ok".to_string())
    });
    srv
}

fn stdio(srv: &McpServer, req: &Value) -> Value {
    let out = srv
        .handle_json(&serde_json::to_vec(req).expect("encode"))
        .expect("response");
    serde_json::from_slice(&out).expect("decode")
}

fn bare_list(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {}})
}

fn modern_meta(version: &str) -> Value {
    json!({"io.modelcontextprotocol/protocolVersion": version,
           "io.modelcontextprotocol/clientCapabilities": {}})
}

#[test]
fn stdio_request_without_meta_before_initialize_is_invalid_params() {
    let srv = server();
    let resp = stdio(&srv, &bare_list(1));
    assert_eq!(resp["error"]["code"], json!(CODE_INVALID_PARAMS), "{resp}");
}

#[test]
fn stdio_initialize_opens_the_legacy_era() {
    let srv = server();
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "old", "version": "1"}}});
    let resp = stdio(&srv, &init);
    assert_eq!(
        resp["result"]["protocolVersion"],
        json!("2025-06-18"),
        "{resp}"
    );
    let list = stdio(&srv, &bare_list(2));
    assert!(list["result"]["tools"].is_array(), "{list}");
}

#[test]
fn initialize_with_an_unknown_version_gets_the_newest_legacy_one() {
    let srv = server();
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2024-11-05", "capabilities": {}}});
    let resp = stdio(&srv, &init);
    assert_eq!(
        resp["result"]["protocolVersion"],
        json!("2025-11-25"),
        "{resp}"
    );
}

fn post(body: &Value) -> HttpRequest {
    HttpRequest::post("/mcp", serde_json::to_vec(body).expect("encode"))
}

fn error_code(resp: &passmcp_sdk::http::HttpResponse) -> Value {
    let body: Value = serde_json::from_slice(&resp.body).expect("json body");
    body["error"]["code"].clone()
}

#[test]
fn http_post_without_protocol_version_header_is_header_mismatch() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let mut req = bare_list(1);
    req["params"]["_meta"] = modern_meta("2026-07-28");
    let resp = handler.handle(&post(&req));
    assert_eq!(resp.status, 400);
    assert_eq!(error_code(&resp), json!(CODE_HEADER_MISMATCH));
}

#[test]
fn http_initialize_without_header_is_served() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-11-25", "capabilities": {}}});
    assert_eq!(handler.handle(&post(&init)).status, 200);
}

#[test]
fn http_legacy_header_serves_a_request_without_meta() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let resp =
        handler.handle(&post(&bare_list(2)).with_header(HEADER_PROTOCOL_VERSION, "2025-11-25"));
    assert_eq!(resp.status, 200);
}

#[test]
fn http_header_must_match_the_meta_version() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let mut req = bare_list(3);
    req["params"]["_meta"] = modern_meta("2025-11-25");
    let resp = handler.handle(&post(&req).with_header(HEADER_PROTOCOL_VERSION, "2026-07-28"));
    assert_eq!(resp.status, 400);
    assert_eq!(error_code(&resp), json!(CODE_HEADER_MISMATCH));
}

#[test]
fn http_client_sends_the_protocol_version_header_unasked() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let tr = HttpTransport::new("http://127.0.0.1/mcp", &mut handler);
    let mut cli = McpClient::new(tr);
    let tools = cli.list_tools().expect("tools/list over HTTP");
    assert_eq!(tools.len(), 1);
}

#[test]
fn http_handshake_client_sends_the_negotiated_version() {
    use passmcp_sdk::client::Transport;
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let mut tr = HttpTransport::new("http://127.0.0.1/mcp", &mut handler);
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {}}});
    tr.send_json(&serde_json::to_vec(&init).expect("encode"))
        .expect("initialize");
    let out = tr
        .send_json(&serde_json::to_vec(&bare_list(2)).expect("encode"))
        .expect("tools/list")
        .expect("body");
    let resp: Value = serde_json::from_slice(&out).expect("decode");
    assert!(resp["result"]["tools"].is_array(), "{resp}");
}
