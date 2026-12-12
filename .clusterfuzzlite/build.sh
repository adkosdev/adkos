#!/bin/bash -eu
# Builds the fuzz targets in fuzz/ for ClusterFuzzLite, and gives each one
# the hand-made seeds and saved regressions of fuzz/ as its starting corpus.
# RUSTUP_TOOLCHAIN, set in the Dockerfile, wins over rust-toolchain.toml.

cd "$SRC/adkos"
cargo fuzz build -O --debug-assertions

built=fuzz/target/x86_64-unknown-linux-gnu/release
for source in fuzz/fuzz_targets/*.rs; do
    target=$(basename "$source" .rs)
    cp "$built/$target" "$OUT/"
    inputs=()
    for kind in seeds regressions; do
        if [ -d "fuzz/$kind/$target" ]; then
            inputs+=("fuzz/$kind/$target")
        fi
    done
    if [ ${#inputs[@]} -gt 0 ]; then
        zip -q -j -r "$OUT/${target}_seed_corpus.zip" "${inputs[@]}"
    fi
done
