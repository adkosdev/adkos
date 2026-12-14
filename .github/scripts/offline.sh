#!/bin/sh
# Runs a command with no network, as the calling user: in a new network
# namespace of the runner's own kernel, which holds only the loopback
# interface (QEMU forwards host ports on it). Cargo is told it is offline,
# so it fails at once instead of waiting. Needs sudo, unshare, setpriv and
# ip, which Ubuntu's runner images have. See docs/dependencies.md.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: offline.sh <command> [<argument>...]" >&2
    exit 2
fi
exec sudo --preserve-env unshare --net -- sh -c '
    ip link set lo up
    user=$1 group=$2 home=$3 path=$4
    shift 4
    exec setpriv --reuid="$user" --regid="$group" --init-groups \
        env HOME="$home" PATH="$path" CARGO_NET_OFFLINE=true "$@"
' offline "$(id -u)" "$(id -g)" "$HOME" "$PATH" "$@"
