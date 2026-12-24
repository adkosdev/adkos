#!/bin/sh
# Runs a command with no network, as the calling user, so that the code of
# a crate that runs while building can neither reach out nor change what
# later steps run with the network. The command gets:
# - a network namespace that holds only the loopback interface;
# - a process namespace, killed when the command ends, so it sees no process
#   outside, whose /proc/<pid>/root would lead around the mounts below;
# - a read-only system, an empty /run, which hides the sockets that could
#   still reach out (systemd-resolved's DNS, D-Bus, Docker), and a /tmp and
#   shared memory of its own;
# - a home and a checkout, this script and .git included, where what it
#   writes is thrown away, except in the build directories `kept` lists;
# - no supplementary group and no way to gain privileges (no_new_privs), so
#   no sudo;
# - only the variables `passed` names, and CARGO_NET_OFFLINE=true, so Cargo
#   fails at once instead of waiting.
# Run it from the root of the checkout. Needs sudo, unshare, mount, setpriv
# and ip, which Ubuntu's runner images have. See docs/dependencies.md.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: offline.sh <command> [<argument>...]" >&2
    exit 2
fi
passed='^(CI|LANG|CARGO_HOME|CARGO_TERM_COLOR|RUSTUP_HOME|RUSTUP_TOOLCHAIN|XDG_CACHE_HOME|ADKOS_[A-Z_]+)$'
kept="target fuzz/target fuzz/corpus fuzz/artifacts loom/target"

# As arguments of env, because sudo-rs has no --preserve-env.
for name in $(awk 'BEGIN { for (name in ENVIRON) print name }' | grep -E "$passed"); do
    set -- "$name=$(printenv "$name")" "$@"
done
for directory in $kept; do
    if [ -d "$(dirname "$directory")" ]; then
        mkdir -p "$directory"
    fi
done
tmp=$(mktemp -d)
# As root, for a directory the command left without write permission.
trap 'sudo rm -rf "$tmp"' EXIT

sudo unshare --net --ipc --pid --fork --kill-child --mount-proc -- sh -c '
    set -eu
    uid=$1 gid=$2 user=$3 home=$4 path=$5 checkout=$6 tmp=$7 kept=$8
    shift 8
    ip link set lo up
    mount -t tmpfs -o mode=755 none /run
    for directory in $kept; do
        if [ -d "$checkout/$directory" ]; then
            mkdir -p "/run/kept/$directory"
            mount --rbind "$checkout/$directory" "/run/kept/$directory"
        fi
    done
    mkdir /run/private-tmp
    mount --bind "$tmp" /run/private-tmp
    # Mounts over $1 a copy of it whose changes stay in memory, in $2.
    discard_writes() {
        mkdir -p "$2/changes" "$2/work"
        chown --reference="$1" "$2/changes"
        chmod --reference="$1" "$2/changes"
        mount -t overlay -o "lowerdir=$1,upperdir=$2/changes,workdir=$2/work" none "$1"
    }
    mkdir -m 700 /run/discarded
    discard_writes "$home" /run/discarded/home
    case $checkout/ in
        "$home"/*) ;;
        *) discard_writes "$checkout" /run/discarded/checkout ;;
    esac
    for directory in $kept; do
        if [ -d "/run/kept/$directory" ]; then
            mount --rbind "/run/kept/$directory" "$checkout/$directory"
        fi
    done
    mount --bind /run/private-tmp /tmp
    mount -t tmpfs -o mode=1777 none /dev/shm
    mount -o remount,bind,ro /
    cd "$checkout"
    # Not the last command, so that sh stays the first process and reaps.
    setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
        env -i USER="$user" LOGNAME="$user" HOME="$home" PATH="$path" \
        CARGO_NET_OFFLINE=true "$@" || exit "$?"
' offline "$(id -u)" "$(id -g)" "$(id -un)" "$HOME" "$PATH" "$PWD" "$tmp" "$kept" "$@"
