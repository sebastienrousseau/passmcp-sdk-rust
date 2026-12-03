# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's Rust builder, pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:b68760c2629ebc6ebc1ac3338770e003dc915a596b71e63d446bd0effe9a90f5
COPY . $SRC/passmcp-sdk-rust
WORKDIR $SRC/passmcp-sdk-rust
COPY .clusterfuzzlite/build.sh $SRC/
