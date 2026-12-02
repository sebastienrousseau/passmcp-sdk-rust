// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! MCP `2026-07-28` stateless-revision wire requirements.

use passmcp_sdk::{
    client::McpClient,
    server::McpServer,
    types::{
        CacheHints, Resource, ResourceContents, SdkError, Tool, CACHE_SCOPE_PUBLIC,
        META_SERVER_INFO,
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
