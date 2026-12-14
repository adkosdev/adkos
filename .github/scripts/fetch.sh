#!/bin/sh
# Downloads, with the network, what the offline steps need and runs no
# crate's code: every crate each lock file names, checked against its
# SHA-256 there, and cargo-deny's advisory database. See offline.sh.
set -eu
for workspace in . fuzz loom; do
    cargo fetch --locked --manifest-path "$workspace/Cargo.toml"
done
cargo deny fetch db
