<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable changes to passmcp-sdk-rust are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions are
[Semantic Versioning](https://semver.org/) shaped.

**This repository carries passmcp's version.** It is in lockstep with
[passmcp](https://github.com/sebastienrousseau/passmcp) ([ADR 0013](https://github.com/sebastienrousseau/passmcp/blob/main/docs/adr/0013-language-sdks-are-apache-satellites.md)):
it starts at `Status: Unreleased` on `feat/v0.0.10` and joins the family
release stream with its first signed tag.

## [Unreleased]

## [0.0.11] - 2026-12-03

### Added

- **Releases carry their source archive, `checksums.txt` and SLSA build
  provenance** (`checksums.txt.intoto.jsonl`); verify with
  `gh attestation verify <file> --owner sebastienrousseau`. The notes'
  Checksums section now lists every attached asset.
- **Releases publish `passmcp-sdk` to crates.io.** A pushed `v*` tag runs
  `cargo publish --locked` after the GitHub release, from the `crates-io`
  environment, authenticated by crates.io trusted publishing (or a
  `CARGO_REGISTRY_TOKEN` secret, which the crate's first publish needs).
  Pull requests and manual dry runs never publish. The package now carries
  only what the `include` list in `Cargo.toml` names (sources, tests,
  examples, test data with the fuzz regression inputs, README, CHANGELOG
  and licences), plus the manifest and lockfile cargo adds.
- **OpenSSF Scorecard, CodeQL (Rust and Actions), DCO and PR-base
  workflows, Dependabot (Cargo and Actions) and `CODEOWNERS`**, the same
  pinned actions the passmcp family uses.
- **Fuzzing**: cargo-fuzz targets in `fuzz/` for the JSON-RPC dispatcher,
  HTTP/1.1 request handling, `WWW-Authenticate` parsing and attestation
  statements, run by `make fuzz` and by ClusterFuzzLite on every pull
  request (AddressSanitizer). `fuzz/` is its own workspace, so
  `libfuzzer-sys` never reaches users; the dependencies are recorded in
  ADR 0002.

### Changed

- **`sha2` 0.11, and Rust 1.88 or later.** `sha2` moves from 0.10 to
  0.11, whose releases from 0.11.1 need Rust 1.88, so `rust-version` and
  the CI toolchain matrix move from 1.85 to 1.88. The new crypto stack
  brings in `hybrid-array` and `const-oid` in place of `generic-array`
  and `version_check`, recorded in ADR 0002. Hashes and their encodings
  are unchanged.

### Fixed

- **An empty `WWW-Authenticate` parameter reads as absent.**
  `BearerChallenge::parse` kept `error=""` (and an empty `scope`,
  `error_description` or `resource_metadata`) as `Some("")`, while
  `header_value` drops empty values, so a parsed challenge did not
  survive formatting and parsing again. RFC 6749 Appendix A, which RFC
  6750 §3 uses, gives each value at least one character; the parser now
  treats an empty one as missing. Found by ClusterFuzzLite; every input a
  fuzz target has failed on is kept in `testdata/fuzz/` and replayed by
  `cargo test`.
- **Every `2026-07-28` result carries `resultType: "complete"`** and names
  the server under `_meta["io.modelcontextprotocol/serverInfo"]`.
  `server/discover` answered `"discover"`, which no revision defines.
- **Requests missing half their `_meta` are rejected** with `-32602` (HTTP
  `400`): a request that carries one of
  `io.modelcontextprotocol/protocolVersion` and
  `io.modelcontextprotocol/clientCapabilities` without the other, or, over
  HTTP with `MCP-Protocol-Version: 2026-07-28`, neither. `McpClient` now
  sends both keys on every request at `2026-07-28`.
- **Older revisions are served only once the client opens with
  `initialize`**, as the `2026-07-28` versioning page's backward
  compatibility section requires of a dual-era server. Over stdio, a
  request with no `_meta` before `initialize` is now `-32602` instead of
  being served as an older revision's request. Over Streamable HTTP the
  `MCP-Protocol-Version` header decides: a POST without it is `400` with
  `-32020` unless it is the opening `initialize`, and a header that
  disagrees with the body's `_meta` version is `-32020` too. `initialize`
  answers with the client's handshake revision when supported, otherwise
  `2025-11-25`, rather than `2026-07-28`. `HttpTransport` now sends
  `MCP-Protocol-Version` on every request: the `_meta` version, or the
  revision `initialize` negotiated.
- **SEP-2549 cache hints on `resources/read` and `server/discover`**:
  `ttlMs` and `cacheScope` now appear on both, as on the list results.
- **`Mcp-Name` is mirrored and validated** on Streamable HTTP:
  `HttpTransport` sends it for `tools/call`, `prompts/get` and
  `resources/read` (Base64 sentinel form for non-plain values), and
  `HttpServerHandler` answers `-32020` with HTTP `400` when it disagrees
  with the body. `HEADER_NAME` is exported.
- **`AuthorizationServerMetadata::validate_oauth21` compares the issuer by
  exact string** (RFC 8414 §3.3): an issuer differing only in host case or
  a trailing slash is no longer accepted.
- **`serve_http1_stream` sends `Connection: close`**: it serves one request
  per stream, and without the header an HTTP/1.1 client reused the closed
  connection and read EOF (passmcp `performance.concurrency` failed).

### Security

- **Session IDs and PKCE verifiers come only from the OS random source**
  ([GHSA-r3px-6r5h-x9m9](https://github.com/sebastienrousseau/passmcp-sdk-rust/security/advisories/GHSA-r3px-6r5h-x9m9)).
  With sessions on, `Mcp-Session-Id` values were a process-wide counter,
  so one ID revealed the others; they now carry 128 bits from the OS
  random source on every platform, through `getrandom` (default features
  off). `generate_verifier` no longer falls back to a hash of the time and
  process id where `/dev/urandom` is missing. If the OS source fails,
  `initialize` with sessions on answers `500` and `generate_verifier`
  returns an error instead. Affects 0.0.10.
- **A `Bearer` prefix split inside a multi-byte character no longer
  panics**
  ([GHSA-92qg-93cr-wvhc](https://github.com/sebastienrousseau/passmcp-sdk-rust/security/advisories/GHSA-92qg-93cr-wvhc)).
  `HttpServerHandler` with bearer auth and `BearerChallenge::parse`
  sliced the peer's `Authorization` or `WWW-Authenticate` value at byte 7;
  when that byte fell inside a UTF-8 character the slice panicked, so one
  unauthenticated request could crash a server (and a server's challenge a
  client). Such a value is now simply not a Bearer prefix: the server
  answers `401` and the parser returns an error. Affects 0.0.10.

## [0.0.10] - 2026-11-13

### Added

- **Initial Rust MCP client and server core (`passmcp-sdk`)** covering MCP
  revisions `2025-06-18`, `2025-11-25`, and `2026-07-28`: capability-gated
  JSON-RPC 2.0 dispatch (`initialize`, `ping`, stateless `server/discover`,
  `tools/list`, `tools/call` with `inputSchema` validation and
  `structuredContent`, `resources/list`, `resources/templates/list`,
  `resources/read`, `prompts/list`, `prompts/get`), SEP-2164 unknown-resource
  errors (`-32602` with `error.data.uri` on `2026-07-28`), SEP-2549 list cache
  hints (`ttlMs` and `cacheScope`), and read-only-by-default client tool
  execution policy (`readOnlyHint: true`).
- **Complete `stdio` and Streamable `http` transports**: newline-delimited
  UTF-8 `serve_stdio` and `StdioTransport` (in-memory streams and spawned child
  processes), plus `HttpServerHandler`, `serve_http1_stream`, and
  `HttpTransport` with strict `OriginGuard` checking, RFC 9728 `401`
  `WWW-Authenticate` Bearer challenges, `-32020` mirrored routing header
  validation, stateless `404` `-32601` responses, and optional `Mcp-Session-Id`
  session management.
- **OAuth 2.1, S256 PKCE, and metadata discovery (`passmcp_sdk::oauth`)**:
  RFC 7636 `generate_verifier`, `compute_s256_challenge`, and constant-time
  `verify_s256`, `WWW-Authenticate` Bearer challenge builder and parser,
  RFC 9728 Protected Resource Metadata URL derivation and resource-binding
  validation, and RFC 8414 Authorization Server Metadata validation.
- **Offline `passmcp` attestation verifier (`passmcp_sdk::attestation`)** for
  `https://in-toto.io/Statement/v1` statements carrying
  `https://satellion.com/attestation/mcp-evaluation/v1`, plus runnable
  `examples/quickstart.rs` and `examples/stdio_server.rs` verified live under
  `passmcp check --stdio` with zero failures and zero warnings.
