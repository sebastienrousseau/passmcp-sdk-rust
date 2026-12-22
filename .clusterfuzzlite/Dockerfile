# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's Rust builder, pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:6dcc9747714999670c3e4d03fdbd598f39161f6a3dc7424d694e1ea8c097d8f2
COPY . $SRC/passmcp-sdk-rust
WORKDIR $SRC/passmcp-sdk-rust
COPY .clusterfuzzlite/build.sh $SRC/
