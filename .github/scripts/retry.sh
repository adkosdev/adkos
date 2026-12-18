#!/bin/sh
# Runs a download command up to four times, waiting 15, 45 and 90 seconds
# between tries, so a reset connection to a package server does not fail a
# job. Only for steps that fetch something whose content is checked (a lock
# file's checksum, a pinned SHA-256, apt's signatures): a retry here cannot
# hide a fault in the code. The workflows test in xtask requires it before
# every download command in .github/.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: retry.sh <command> [<argument>...]" >&2
    exit 2
fi
for wait in 15 45 90; do
    "$@" && exit 0
    echo "::warning::retry.sh: '$*' failed; trying again in ${wait}s" >&2
    sleep "$wait"
done
exec "$@"
