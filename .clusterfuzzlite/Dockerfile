# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's Rust builder, pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:7fdc970718a07947e79c44590bd26503ed46eb7c691fbef0214f7a9278c1d089
COPY . $SRC/passmcp-sdk-rust
WORKDIR $SRC/passmcp-sdk-rust
COPY .clusterfuzzlite/build.sh $SRC/
