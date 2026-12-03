// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Wire rules the stateless `2026-07-28` revision adds to every message.

use serde_json::{json, Value};

use crate::types::{
    CacheHints, RpcError, ServerInfo, CODE_INVALID_PARAMS, META_CLIENT_CAPABILITIES,
    META_PROTOCOL_VERSION, META_SERVER_INFO,
};

/// `resultType` of a result that needs nothing more from the client.
pub(crate) const RESULT_COMPLETE: &str = "complete";

/// Marks `result` as `"complete"` unless it already states a `resultType`,
/// and names the server under `_meta["io.modelcontextprotocol/serverInfo"]`.
pub(crate) fn stamp_result(result: &mut Value, info: &ServerInfo) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    obj.entry("resultType")
        .or_insert_with(|| json!(RESULT_COMPLETE));
    let meta = obj.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta) = meta.as_object_mut() {
        meta.entry(META_SERVER_INFO).or_insert_with(|| json!(info));
    }
}

/// Adds the request `_meta` a `2026-07-28` client sends on every request:
/// its protocol revision and its (empty) client capabilities.
pub(crate) fn add_request_meta(params: &mut Value, revision: &str) {
    let Some(obj) = params.as_object_mut() else {
        return;
    };
    let meta = obj.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta) = meta.as_object_mut() {
        meta.insert(META_PROTOCOL_VERSION.to_string(), json!(revision));
        meta.entry(META_CLIENT_CAPABILITIES)
            .or_insert_with(|| json!({}));
    }
}

/// Puts SEP-2549 `ttlMs` and `cacheScope` on `result` and in its `_meta`.
pub(crate) fn add_cache_hints(result: &mut Value, hints: &CacheHints) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    obj.insert("ttlMs".to_string(), json!(hints.ttl_ms));
    obj.insert("cacheScope".to_string(), json!(hints.cache_scope));
    let meta = obj.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta) = meta.as_object_mut() {
        meta.insert("ttlMs".to_string(), json!(hints.ttl_ms));
        meta.insert("cacheScope".to_string(), json!(hints.cache_scope));
    }
}

/// How a request's revision was decided, per the versioning page's
/// "Backward Compatibility with Initialization-Based Versions".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Era {
    /// No transport signal: legacy only once the client opened with
    /// `initialize` (`opened`), otherwise the request is `2026-07-28`.
    Process {
        /// Whether this process has already answered an `initialize`.
        opened: bool,
    },
    /// The HTTP `MCP-Protocol-Version` header named `2026-07-28`.
    Modern,
    /// The HTTP header named a handshake revision, or `initialize` opened
    /// without one: no request `_meta` is expected.
    Legacy,
}

/// Methods the handshake revisions define that a `2026-07-28` server still
/// answers for the older revisions it lists in `supportedVersions`. Their
/// requests carry no `_meta`.
fn is_handshake_method(method: &str) -> bool {
    matches!(method, "initialize" | "ping") || method.starts_with("notifications/")
}

/// Checks the request `_meta` the `2026-07-28` revision requires: the protocol
/// version and the client capabilities, together. A request with neither key
/// is served as an older revision's only in [`Era::Legacy`], or in
/// [`Era::Process`] after the client opened with `initialize`. Anything else
/// is `-32602`.
pub(crate) fn check_request_meta(method: &str, params: &Value, era: Era) -> Result<(), RpcError> {
    if is_handshake_method(method) || era == Era::Legacy {
        return Ok(());
    }
    let meta = params.get("_meta").and_then(Value::as_object);
    let field = |key: &str| meta.and_then(|m| m.get(key));
    let version = field(META_PROTOCOL_VERSION);
    let caps = field(META_CLIENT_CAPABILITIES);
    let complete = version.is_some_and(Value::is_string) && caps.is_some_and(Value::is_object);
    let legacy = era == (Era::Process { opened: true }) && version.is_none() && caps.is_none();
    if complete || legacy {
        return Ok(());
    }
    Err(RpcError {
        code: CODE_INVALID_PARAMS,
        message: format!(
            "request _meta must carry {META_PROTOCOL_VERSION} and {META_CLIENT_CAPABILITIES}"
        ),
        data: None,
    })
}

/// The `_meta` protocol version a request body states, if any.
pub(crate) fn meta_version(params: &Value) -> Option<&str> {
    params
        .get("_meta")
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str)
}
