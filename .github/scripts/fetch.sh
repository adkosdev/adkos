#!/bin/sh
# Downloads, with the network, what the offline steps need, and runs no
# crate's code: every crate each lock file names, checked against its
# SHA-256 there, and with `advisories` also cargo-deny's advisory database
# and crates.io index, which its check of yanked versions reads. See
# offline.sh.
set -eu
case $#:${1-} in
    0: | 1:advisories) ;;
    *)
        echo "usage: fetch.sh [advisories]" >&2
        exit 2
        ;;
esac
# `cargo deny fetch` keeps the index entries it finds, so with an index from
# an older cache a version yanked since then would pass.
if [ "${1-}" = advisories ]; then
    rm -rf "${CARGO_HOME:-$HOME/.cargo}/registry/index"
fi
for workspace in . fuzz loom; do
    "$(dirname "$0")/retry.sh" cargo fetch --locked --manifest-path "$workspace/Cargo.toml"
    if [ "${1-}" = advisories ]; then
        "$(dirname "$0")/retry.sh" cargo deny --manifest-path "$workspace/Cargo.toml" fetch db index
    fi
done
