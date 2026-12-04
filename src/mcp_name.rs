// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! The Streamable HTTP `Mcp-Name` header of `2026-07-28`: the tool or prompt
//! name, or the resource URI, mirrored from the body so a gateway can route
//! without parsing it. A value that is not a plain RFC 9110 field value
//! travels in the Base64 sentinel form `=?base64?<standard base64>?=`.

use serde_json::Value;

const PREFIX: &str = "=?base64?";
const SUFFIX: &str = "?=";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The params key a method mirrors into `Mcp-Name`, if it has one.
fn target_key(method: &str) -> Option<&'static str> {
    match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        _ => None,
    }
}

/// The `Mcp-Name` value a client sends for a JSON-RPC request body.
pub(crate) fn header_for(payload: &[u8]) -> Option<String> {
    let req: Value = serde_json::from_slice(payload).ok()?;
    let key = target_key(req.get("method")?.as_str()?)?;
    let name = req.get("params")?.get(key)?.as_str()?;
    Some(encode(name))
}

/// Whether the mirrored `MCP-Method` or `Mcp-Name` header disagrees with the
/// request body. An absent or empty `MCP-Method`, an absent `Mcp-Name`, or an
/// `Mcp-Name` on a method without a target, is not compared.
pub(crate) fn headers_disagree(
    method_header: Option<&str>,
    name_header: Option<&str>,
    method: &str,
    params: &Value,
) -> bool {
    let method_differs = method_header
        .map(str::trim)
        .is_some_and(|m| !m.is_empty() && m != method);
    method_differs || name_differs(name_header, method, params)
}

fn name_differs(header: Option<&str>, method: &str, params: &Value) -> bool {
    let (Some(raw), Some(key)) = (header, target_key(method)) else {
        return false;
    };
    decode(raw).as_deref() != params.get(key).and_then(Value::as_str)
}

fn encode(v: &str) -> String {
    if is_plain(v) {
        return v.to_string();
    }
    format!("{PREFIX}{}{SUFFIX}", b64_encode(v.as_bytes()))
}

fn decode(v: &str) -> Option<String> {
    let inner = v.strip_prefix(PREFIX).and_then(|s| s.strip_suffix(SUFFIX));
    match inner {
        Some(b64) => String::from_utf8(b64_decode(b64)?).ok(),
        None => Some(v.to_string()),
    }
}

/// RFC 9110 field value: visible ASCII, space and tab, no surrounding
/// whitespace, and not mistakable for the sentinel form.
fn is_plain(v: &str) -> bool {
    let edge = |c: Option<char>| matches!(c, Some(' ' | '\t'));
    let sentinel = v.starts_with(PREFIX) && v.ends_with(SUFFIX);
    !sentinel
        && !edge(v.chars().next())
        && !edge(v.chars().last())
        && v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let body = s.trim_end_matches('=');
    if !s.len().is_multiple_of(4) || s.len() - body.len() > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in body.bytes() {
        let v = B64.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_padding_length() {
        for s in ["", "h", "he", "hea", "health", "mem://d\u{f6}c"] {
            assert_eq!(
                b64_decode(&b64_encode(s.as_bytes())).as_deref(),
                Some(s.as_bytes())
            );
        }
        assert_eq!(b64_encode(b"health"), "aGVhbHRo");
        assert_eq!(b64_decode("a"), None);
        assert_eq!(b64_decode("a==="), None);
        assert_eq!(b64_decode("a!=="), None);
    }

    #[test]
    fn plain_values_stay_plain_and_others_are_wrapped() {
        assert_eq!(encode("get_weather"), "get_weather");
        assert!(encode(" lead").starts_with(PREFIX));
        assert!(encode("=?base64?x?=").starts_with(PREFIX));
        assert_eq!(
            decode(&encode("=?base64?x?=")).as_deref(),
            Some("=?base64?x?=")
        );
        assert_eq!(decode("=?base64?!!?="), None);
    }
}
