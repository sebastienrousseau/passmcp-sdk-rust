# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's Rust builder, pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:44ed96e71c8e1123618695f19e2ff18801db978a919ef97fbd5fd9d21b880fa9
COPY . $SRC/passmcp-sdk-rust
WORKDIR $SRC/passmcp-sdk-rust
COPY .clusterfuzzlite/build.sh $SRC/
