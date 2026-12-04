<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 0002 - Fuzzing and release-provenance dependencies

**Status:** Accepted · **Date:** 2026-12-02

## Context

The family keeps third-party dependencies to the strict minimum: each one
needs the maintainer's approval by name, recorded in the repository. The SDK
parses input from the other side of a connection (JSON-RPC frames, HTTP/1.1
requests, `Authorization` and `WWW-Authenticate` values, attestation
statements), which coverage-guided fuzzing tests better than examples, and
its releases need verifiable build provenance. Session IDs and PKCE
verifiers need the operating system's random source on every platform, and
`std` exposes none. Neither a fuzzing engine, a signing service nor access to
each platform's CSPRNG is something to write in-house.

## Decision

The maintainer approved these on 2026-12-02:

1. **cargo-fuzz and `libfuzzer-sys`** (rust-fuzz project) for the libFuzzer
   targets in `fuzz/`. `fuzz/` is its own workspace with its own committed
   `Cargo.lock`, so none of it enters the SDK's dependency graph or what
   users build. That lockfile holds six packages beyond the SDK's own
   graph: `libfuzzer-sys` 0.4.13 and `arbitrary` 1.5.0 at run time, and the
   build-time `cc` 1.12.0, `find-msvc-tools` 0.1.16, `jobserver` 0.1.35 and
   `shlex` 2.0.1 (`getrandom` and `r-efi`, which `jobserver` also uses, are
   in the SDK's graph since item 4). `cargo audit` on `fuzz/Cargo.lock`
   reported no advisory on that date.
2. **ClusterFuzzLite** (Google, OSS-Fuzz) runs those targets on every pull
   request into `main` (`.github/workflows/cflite_pr.yml`): the
   `google/clusterfuzzlite` `build_fuzzers` and `run_fuzzers` actions,
   pinned to the commit of their `v1` tag, and the
   `gcr.io/oss-fuzz-base/base-builder-rust` image, pinned by digest in
   `.clusterfuzzlite/Dockerfile`. The actions run their own
   `clusterfuzzlite-*:v1` images by tag, which the pin on the action does
   not fix.
3. **`actions/attest-build-provenance`** (GitHub) signs SLSA build
   provenance for release assets in the release workflow
   (`.github/workflows/release.yml`, from the 0.0.11 release), pinned to
   v4.2.2's commit.
4. **`getrandom`** (rust-random project) 0.4.3, pinned exactly with default
   features off, as the SDK's only source of randomness (`src/osrand.rs`):
   session IDs and PKCE verifiers. It calls each platform's CSPRNG
   (`getrandom(2)`, `getentropy`, `ProcessPrng` on Windows) where the crate
   previously read `/dev/urandom` and failed on Windows. It adds two
   packages to the SDK's graph: `getrandom` 0.4.3 and `r-efi` 6.0.0 (UEFI
   targets only); `cfg-if` and `libc` were already there. It is left out on
   `wasm32-unknown-unknown`, which would need its `wasm_js` feature and
   `wasm-bindgen`; there both uses fail closed. `cargo audit` reported no
   advisory on 2026-12-02.
5. **`hybrid-array` 0.4 and `const-oid` 0.10** (RustCrypto, the `sha2`
   maintainers), approved on 2026-12-03 when `sha2` moved from 0.10 to
   0.11. They replace `generic-array` 0.14 and `version_check` 0.9 in the
   SDK's graph, which keeps the same package count; `block-buffer`,
   `crypto-common`, `digest` and `cpufeatures` moved up with `sha2`.
   `sha2` 0.11.1 and later need Rust 1.88, so the SDK's `rust-version`
   rose from 1.85 to 1.88. `cargo audit` reported no advisory on
   2026-12-03.

## Consequences

- `make fuzz` runs each target locally for `FUZZ_SECONDS` (nightly
  toolchain and cargo-fuzz needed); CI fuzzes the targets a change touches
  for five minutes with AddressSanitizer.
- A failure of the OS random source is an error (`initialize` with
  sessions on answers 500, `generate_verifier` returns `Err`), never a
  weaker fallback.
- Updating any of these is routine (Dependabot covers the actions); adding
  another dependency needs its own approval and a new record here.
