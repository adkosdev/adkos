# The image ClusterFuzzLite (and OSS-Fuzz) builds the fuzz targets in. It is
# pinned by digest, so a changed image cannot slip into the build unseen;
# Dependabot proposes new digests. The nightly below is moved by hand.
FROM gcr.io/oss-fuzz-base/base-builder-rust:latest@sha256:f17ba485c16f614eb1d19f8ca89bf8904b5ce6416f9a367617cd65e5107bf749
# The image's own nightly is too old for the code; this one is pinned too.
ENV RUSTUP_TOOLCHAIN=nightly-2026-12-10
COPY .github/scripts/retry.sh /usr/local/bin/
RUN retry.sh rustup toolchain install $RUSTUP_TOOLCHAIN --profile minimal
COPY . $SRC/adkos
WORKDIR $SRC/adkos
COPY .clusterfuzzlite/build.sh $SRC/
