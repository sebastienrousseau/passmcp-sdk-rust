// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Free helpers the server's dispatch uses: parameter extraction and
//! JSON-RPC error encoding.

use serde::Serialize;
use serde_json::{json, Value};

use crate::types::{
    PromptArgs, RpcError, CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS, CODE_RESOURCE_NOT_FOUND_LEGACY,
    REVISION_2026_07_28,
};

pub(super) fn firsts<A: Clone, B>(items: &[(A, B)]) -> Vec<A> {
    items.iter().map(|(a, _)| a.clone()).collect()
}

pub(super) fn required_str<'a>(
    params: &'a Value,
    key: &str,
    err_msg: &str,
) -> Result<&'a str, RpcError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| rpc_err(CODE_INVALID_PARAMS, err_msg))
}

pub(super) fn extract_prompt_args(value: Option<&Value>) -> PromptArgs {
    let mut out = PromptArgs::new();
    if let Some(obj) = value.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

pub(super) fn matches_template_prefix(uri_template: &str, uri: &str) -> bool {
    match uri_template.split_once('{') {
        Some((prefix, _)) => {
            !prefix.is_empty() && uri.starts_with(prefix) && uri.len() > prefix.len()
        }
        None => uri_template == uri,
    }
}

pub(super) fn missing_resource_error(revision: &str, uri: &str) -> RpcError {
    let code = if revision == REVISION_2026_07_28 {
        CODE_INVALID_PARAMS
    } else {
        CODE_RESOURCE_NOT_FOUND_LEGACY
    };
    RpcError {
        code,
        message: format!("resource {uri:?} not found; call resources/list for available URIs"),
        data: Some(json!({"uri": uri})),
    }
}

pub(super) fn to_json_value<T: Serialize>(value: T) -> Result<Value, RpcError> {
    serde_json::to_value(value).map_err(|e| rpc_err(CODE_INTERNAL_ERROR, e.to_string()))
}

pub(crate) fn rpc_err(code: i32, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
        data: None,
    }
}

pub(crate) fn encode_error(id: Value, code: i32, message: &str, data: Option<Value>) -> Vec<u8> {
    let err = RpcError {
        code,
        message: message.to_string(),
        data,
    };
    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "error": err})).unwrap_or_default()
}
