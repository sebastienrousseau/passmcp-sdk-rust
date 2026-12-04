// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! MCP `2026-07-28` stateless-revision wire requirements.

use passmcp_sdk::{
    client::{McpClient, Transport},
    http::{
        HttpRequest, HttpResponse, HttpServerHandler, HttpTransport, HEADER_METHOD, HEADER_NAME,
        HEADER_PROTOCOL_VERSION,
    },
    server::McpServer,
    types::{
        CacheHints, Resource, ResourceContents, SdkError, Tool, CACHE_SCOPE_PUBLIC,
        CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, META_SERVER_INFO,
    },
};
use serde_json::{json, Value};

fn server() -> McpServer {
    let hints = CacheHints::new(60_000, CACHE_SCOPE_PUBLIC).expect("hints");
    let mut srv = McpServer::new("stateless-rust", "0.0.11").with_cache_hints(hints);
    srv.register_tool(Tool::read_only("health", "Read-only probe"), |_| {
        Ok("ok".to_string())
    });
    srv.register_resource(
        Resource {
            uri: "mem://doc".into(),
            name: "doc".into(),
            ..Resource::default()
        },
        |uri| {
            Ok(ResourceContents {
                uri: uri.to_string(),
                mime_type: None,
                text: Some("body".into()),
            })
        },
    );
    srv
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

fn call(srv: &McpServer, method: &str, mut params: Value) -> Value {
    params["_meta"] = meta();
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let raw = srv
        .handle_json(&serde_json::to_vec(&req).expect("encode"))
        .expect("response");
    serde_json::from_slice(&raw).expect("decode")
}

#[test]
fn every_result_is_complete_and_names_the_server() {
    let srv = server();
    let cases = [
        ("server/discover", json!({})),
        ("ping", json!({})),
        ("tools/list", json!({})),
        ("tools/call", json!({"name": "health"})),
        ("resources/list", json!({})),
        ("resources/read", json!({"uri": "mem://doc"})),
    ];
    for (method, params) in cases {
        let resp = call(&srv, method, params);
        let result = &resp["result"];
        assert_eq!(result["resultType"], json!("complete"), "{method}: {resp}");
        assert_eq!(
            result["_meta"][META_SERVER_INFO]["name"],
            json!("stateless-rust"),
            "{method}: {resp}"
        );
    }
}

#[test]
fn client_requests_carry_protocol_version_and_capabilities() {
    let mut sent: Vec<Value> = Vec::new();
    let transport = |payload: &[u8]| -> Result<Option<Vec<u8>>, SdkError> {
        sent.push(serde_json::from_slice(payload).expect("request json"));
        Ok(Some(
            br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#.to_vec(),
        ))
    };
    let mut cli = McpClient::new(transport);
    cli.list_tools().expect("tools/list");
    drop(cli);
    let meta = &sent[0]["params"]["_meta"];
    assert_eq!(
        meta["io.modelcontextprotocol/protocolVersion"],
        json!("2026-07-28")
    );
    assert!(
        meta["io.modelcontextprotocol/clientCapabilities"].is_object(),
        "{meta}"
    );
}

fn raw(srv: &McpServer, req: &Value) -> Value {
    let out = srv
        .handle_json(&serde_json::to_vec(req).expect("encode"))
        .expect("response");
    serde_json::from_slice(&out).expect("decode")
}

#[test]
fn request_with_half_its_meta_is_invalid_params() {
    let srv = server();
    let halves = [
        json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28"}),
        json!({"io.modelcontextprotocol/clientCapabilities": {}}),
    ];
    for half in halves {
        let req = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list",
                         "params": {"_meta": half}});
        let resp = raw(&srv, &req);
        assert_eq!(resp["error"]["code"], json!(CODE_INVALID_PARAMS), "{resp}");
    }
    let legacy = json!({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {}});
    assert!(raw(&srv, &legacy)["result"].is_object());
}

fn http_post(body: &Value) -> HttpRequest {
    HttpRequest::post("/mcp", serde_json::to_vec(body).expect("encode"))
        .with_header(HEADER_PROTOCOL_VERSION, "2026-07-28")
        .with_header(HEADER_METHOD, body["method"].as_str().unwrap_or_default())
}

#[test]
fn http_request_without_meta_is_400_invalid_params() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let bare = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}});
    let resp = handler.handle(&http_post(&bare));
    assert_eq!(resp.status, 400);
    let body: Value = serde_json::from_slice(&resp.body).expect("json body");
    assert_eq!(body["error"]["code"], json!(CODE_INVALID_PARAMS), "{body}");

    let mut good = bare.clone();
    good["params"]["_meta"] = meta();
    assert_eq!(handler.handle(&http_post(&good)).status, 200);
}

#[test]
fn read_and_discover_carry_cache_hints() {
    let srv = server();
    for (method, params) in [
        ("server/discover", json!({})),
        ("resources/read", json!({"uri": "mem://doc"})),
    ] {
        let resp = call(&srv, method, params);
        assert_eq!(resp["result"]["ttlMs"], json!(60_000), "{method}: {resp}");
        assert_eq!(
            resp["result"]["cacheScope"],
            json!("public"),
            "{method}: {resp}"
        );
    }
}

#[test]
fn http_mcp_name_must_match_the_body() {
    let srv = server();
    let mut handler = HttpServerHandler::new(&srv);
    let mut body = json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                          "params": {"name": "health"}});
    body["params"]["_meta"] = meta();
    let cases = [
        ("other", 400),
        ("health", 200),
        ("=?base64?aGVhbHRo?=", 200),
    ];
    for (name, status) in cases {
        let resp = handler.handle(&http_post(&body).with_header(HEADER_NAME, name));
        assert_eq!(resp.status, status, "Mcp-Name {name}");
        if status == 400 {
            let err: Value = serde_json::from_slice(&resp.body).expect("json body");
            assert_eq!(err["error"]["code"], json!(CODE_HEADER_MISMATCH), "{err}");
        }
    }
}

#[test]
fn http_client_mirrors_mcp_name() {
    let mut seen: Vec<Option<String>> = Vec::new();
    let rt = |req: HttpRequest| -> Result<HttpResponse, SdkError> {
        seen.push(req.header(HEADER_NAME).map(str::to_string));
        Err(SdkError::Transport("stop".into()))
    };
    let mut tr =
        HttpTransport::new("http://127.0.0.1/mcp", rt).with_stateless_headers("2026-07-28");
    for uri in ["mem://doc", "mem://d\u{f6}c"] {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                         "params": {"uri": uri}});
        let _ = tr.send_json(&serde_json::to_vec(&req).expect("encode"));
    }
    drop(tr);
    assert_eq!(seen[0].as_deref(), Some("mem://doc"));
    assert_eq!(seen[1].as_deref(), Some("=?base64?bWVtOi8vZMO2Yw==?="));
}
