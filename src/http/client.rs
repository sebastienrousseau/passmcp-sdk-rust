// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Client side of Streamable HTTP: the round-tripper seam and the
//! [`HttpTransport`] that speaks it.

use serde::Deserialize;
use serde_json::Value;

use super::{
    HttpRequest, HttpResponse, HttpServerHandler, HEADER_METHOD, HEADER_NAME,
    HEADER_PROTOCOL_VERSION, HEADER_SESSION_ID,
};
use crate::client::Transport;
use crate::mcp_name;
use crate::stateless::meta_version;
use crate::types::{SdkError, REVISION_2026_07_28};

/// Pluggable HTTP round-tripper used by [`HttpTransport`].
pub trait HttpRoundTripper {
    /// Executes an [`HttpRequest`] and returns the [`HttpResponse`].
    fn round_trip(&mut self, req: HttpRequest) -> Result<HttpResponse, SdkError>;
}

impl HttpRoundTripper for &mut HttpServerHandler<'_> {
    fn round_trip(&mut self, req: HttpRequest) -> Result<HttpResponse, SdkError> {
        Ok(self.handle(&req))
    }
}

impl<F> HttpRoundTripper for F
where
    F: FnMut(HttpRequest) -> Result<HttpResponse, SdkError>,
{
    fn round_trip(&mut self, req: HttpRequest) -> Result<HttpResponse, SdkError> {
        self(req)
    }
}

/// Client Streamable HTTP transport implementing [`Transport`].
pub struct HttpTransport<R> {
    endpoint: String,
    round_tripper: R,
    bearer_token: Option<String>,
    session_id: Option<String>,
    stateless_revision: Option<String>,
    negotiated: Option<String>,
}

impl<R: HttpRoundTripper> HttpTransport<R> {
    /// Creates a client `HttpTransport` posting to `endpoint` via `round_tripper`.
    pub fn new(endpoint: impl Into<String>, round_tripper: R) -> Self {
        Self {
            endpoint: endpoint.into(),
            round_tripper,
            bearer_token: None,
            session_id: None,
            stateless_revision: None,
            negotiated: None,
        }
    }

    /// Attaches `Authorization: Bearer <token>` to outgoing HTTP requests.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Seeds the initial `Mcp-Session-Id` header sent on HTTP requests.
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Mirrors `MCP-Protocol-Version` and `MCP-Method` onto outgoing requests.
    pub fn with_stateless_headers(mut self, revision: impl Into<String>) -> Self {
        self.stateless_revision = Some(revision.into());
        self
    }

    /// Returns the active `Mcp-Session-Id` header value, if any.
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }
}

impl<R: HttpRoundTripper> Transport for HttpTransport<R> {
    fn send_json(&mut self, payload: &[u8]) -> Result<Option<Vec<u8>>, SdkError> {
        let mut req = HttpRequest::post(&self.endpoint, payload.to_vec())
            .with_header("Content-Type", "application/json")
            .with_header("Accept", "application/json, text/event-stream");
        if let Some(tok) = &self.bearer_token {
            req.headers
                .insert("Authorization".to_string(), format!("Bearer {tok}"));
        }
        if let Some(sid) = &self.session_id {
            req.headers
                .insert(HEADER_SESSION_ID.to_string(), sid.clone());
        }
        let version = self.header_version(payload);
        if let Some(rev) = &version {
            req.headers
                .insert(HEADER_PROTOCOL_VERSION.to_string(), rev.clone());
        }
        if self.stateless_revision.is_some() || version.as_deref() == Some(REVISION_2026_07_28) {
            if let Some(method) = extract_json_method(payload) {
                req.headers.insert(HEADER_METHOD.to_string(), method);
            }
            if let Some(name) = mcp_name::header_for(payload) {
                req.headers.insert(HEADER_NAME.to_string(), name);
            }
        }
        let resp = self.round_tripper.round_trip(req)?;
        if let Some(sid) = resp.header(HEADER_SESSION_ID).filter(|s| !s.is_empty()) {
            self.session_id = Some(sid.to_string());
        }
        self.remember_negotiated(payload, &resp);
        decode_http_response(resp)
    }
}

impl<R> HttpTransport<R> {
    /// The `MCP-Protocol-Version` to send: the configured stateless revision,
    /// else the request's own `_meta` version, else the revision an earlier
    /// `initialize` negotiated. `None` only before a handshake client's
    /// `initialize`, which the server reads as the handshake era opening.
    fn header_version(&self, payload: &[u8]) -> Option<String> {
        self.stateless_revision
            .clone()
            .or_else(|| {
                serde_json::from_slice::<Value>(payload)
                    .ok()
                    .and_then(|v| v.get("params").and_then(meta_version).map(str::to_string))
            })
            .or_else(|| self.negotiated.clone())
    }

    /// Keeps the `protocolVersion` an `initialize` answer names.
    fn remember_negotiated(&mut self, payload: &[u8], resp: &HttpResponse) {
        if resp.status != 200 || extract_json_method(payload).as_deref() != Some("initialize") {
            return;
        }
        let version = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .and_then(|v| {
                v.pointer("/result/protocolVersion")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
        if version.is_some() {
            self.negotiated = version;
        }
    }
}

impl<R: HttpRoundTripper> Transport for &mut HttpTransport<R> {
    fn send_json(&mut self, payload: &[u8]) -> Result<Option<Vec<u8>>, SdkError> {
        (**self).send_json(payload)
    }
}

fn extract_json_method(raw: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Peek {
        #[serde(default)]
        method: String,
    }
    serde_json::from_slice::<Peek>(raw)
        .ok()
        .filter(|p| !p.method.is_empty())
        .map(|p| p.method)
}

fn decode_http_response(resp: HttpResponse) -> Result<Option<Vec<u8>>, SdkError> {
    match resp.status {
        202 => Ok(None),
        200 => Ok(Some(resp.body)),
        400 | 404
            if resp
                .header("Content-Type")
                .is_some_and(|ct| ct.starts_with("application/json"))
                && !resp.body.is_empty() =>
        {
            Ok(Some(resp.body))
        }
        status => Err(SdkError::Http {
            status,
            www_authenticate: resp.header("WWW-Authenticate").map(str::to_string),
        }),
    }
}
