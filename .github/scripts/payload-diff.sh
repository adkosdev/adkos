#!/bin/sh
# Writes what differs between two release payloads to payload-diff.html,
# with diffoscope, which it installs from Ubuntu's archive.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: payload-diff.sh <payload> <payload>" >&2
    exit 2
fi
retry="$(dirname "$0")/retry.sh"
# The image's Microsoft source is not used here and sometimes answers 403.
sudo find /etc/apt/sources.list.d -type f -exec grep -q packages.microsoft.com {} \; -delete
"$retry" sudo apt-get update -q
"$retry" sudo apt-get install -y -q --no-install-recommends diffoscope
# diffoscope exits with 1 when the payloads differ, which is why it runs.
diffoscope --html payload-diff.html "$1" "$2" || [ "$?" -eq 1 ]
