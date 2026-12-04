#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# Builds every cargo-fuzz target in fuzz/ and hands the binaries to
# ClusterFuzzLite. The list comes from `cargo fuzz list`, so a new target
# needs no change here.
cd "$SRC/passmcp-sdk-rust"
cargo fuzz build -O --debug-assertions
for target in $(cargo fuzz list); do
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/${target}" "$OUT/"
done
