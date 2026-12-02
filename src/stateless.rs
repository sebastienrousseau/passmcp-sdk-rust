// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Wire rules the stateless `2026-07-28` revision adds to every message.

use serde_json::{json, Value};

use crate::types::{ServerInfo, META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION, META_SERVER_INFO};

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
