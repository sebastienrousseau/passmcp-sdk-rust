<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 0002 - Fuzzing and release-provenance dependencies

**Status:** Accepted · **Date:** 2026-12-02

## Context

The family keeps third-party dependencies to the strict minimum: each one
needs the maintainer's approval by name, recorded in the repository. The SDK
parses input from the other side of a connection (JSON-RPC frames, HTTP/1.1
requests, `Authorization` and `WWW-Authenticate` values, attestation
statements), which coverage-guided fuzzing tests better than examples, and
its releases need verifiable build provenance. Neither a fuzzing engine nor a
signing service is something to write in-house.

## Decision

The maintainer approved these on 2026-12-02:

1. **cargo-fuzz and `libfuzzer-sys`** (rust-fuzz project) for the libFuzzer
   targets in `fuzz/`. `fuzz/` is its own workspace with its own committed
   `Cargo.lock`, so none of it enters the SDK's dependency graph or what
   users build. That lockfile holds eight packages beyond the SDK's own
   graph: `libfuzzer-sys` 0.4.13 and `arbitrary` 1.5.0 at run time, and the
   build-time `cc` 1.12.0, `find-msvc-tools` 0.1.16, `jobserver` 0.1.35,
   `shlex` 2.0.1, `getrandom` 0.4.3 and `r-efi` 6.0.0. `cargo audit` on
   `fuzz/Cargo.lock` reported no advisory on that date.
2. **ClusterFuzzLite** (Google, OSS-Fuzz) runs those targets on every pull
   request into `main` (`.github/workflows/cflite_pr.yml`): the
   `google/clusterfuzzlite` `build_fuzzers` and `run_fuzzers` actions,
   pinned to the commit of their `v1` tag, and the
   `gcr.io/oss-fuzz-base/base-builder-rust` image, pinned by digest in
   `.clusterfuzzlite/Dockerfile`. The actions run their own
   `clusterfuzzlite-*:v1` images by tag, which the pin on the action does
   not fix.
3. **`actions/attest-build-provenance`** (GitHub) signs SLSA build
   provenance for release assets (`.github/workflows/release.yml`), pinned
   to v4.2.2's commit.

## Consequences

- `make fuzz` runs each target locally for `FUZZ_SECONDS` (nightly
  toolchain and cargo-fuzz needed); CI fuzzes the targets a change touches
  for five minutes with AddressSanitizer.
- Updating any of these is routine (Dependabot covers the actions); adding
  another dependency needs its own approval and a new record here.
