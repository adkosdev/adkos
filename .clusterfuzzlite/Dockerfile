# The image ClusterFuzzLite (and OSS-Fuzz) builds the fuzz targets in. It is
# pinned by digest, so a changed image cannot slip into the build unseen;
# Dependabot proposes new digests. The nightly below is moved by hand.
FROM gcr.io/oss-fuzz-base/base-builder-rust:latest@sha256:b8b9f2da8f7e1a987ab1360e952c0a15caf63e028aa5603a6c335acce298a406
# The image's own nightly is too old for the code; this one is pinned too.
ENV RUSTUP_TOOLCHAIN=nightly-2026-12-10
COPY .github/scripts/retry.sh /usr/local/bin/
RUN retry.sh rustup toolchain install $RUSTUP_TOOLCHAIN --profile minimal
COPY . $SRC/adkos
WORKDIR $SRC/adkos
COPY .clusterfuzzlite/build.sh $SRC/
