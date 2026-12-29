#!/bin/sh
# Writes what differs between two release payloads to payload-diff.html,
# with diffoscope, which it installs from Ubuntu's archive.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: payload-diff.sh <payload> <payload>" >&2
    exit 2
fi
scripts="$(dirname "$0")"
# The image's Microsoft source is not used here and sometimes answers 403.
sudo find /etc/apt/sources.list.d -type f -exec grep -q packages.microsoft.com {} \; -delete
"$scripts/retry.sh" "$scripts/apt.sh" 120 update -q
"$scripts/retry.sh" "$scripts/apt.sh" 180 install -yq --download-only --no-install-recommends diffoscope
"$scripts/retry.sh" sudo apt-get install -yq --no-download --no-install-recommends diffoscope
# diffoscope exits with 1 when the payloads differ, which is why it runs.
diffoscope --html payload-diff.html "$1" "$2" || [ "$?" -eq 1 ]
