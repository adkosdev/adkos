#!/bin/sh
# Runs a command with no network, as the calling user: in new network and
# mount namespaces of the runner's own kernel. The network namespace holds
# only the loopback interface; an empty /run hides the sockets that could
# still reach out from it (systemd-resolved's DNS, D-Bus, Docker). The
# command cannot use sudo or gain privileges (no_new_privs), keeps no
# supplementary group, and sees only the variables `kept` names, with
# CARGO_NET_OFFLINE=true so Cargo fails at once instead of waiting. The
# checkout's .git, the toolchains and the fetched crates are read-only, as
# later steps run them with the network; other files the calling user can
# write, such as target/, stay writable. Needs sudo, unshare, mount, setpriv
# and ip, which Ubuntu's runner images have. See docs/dependencies.md.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: offline.sh <command> [<argument>...]" >&2
    exit 2
fi
kept() {
    case $1 in
        HOME | PATH | LANG | TMPDIR | CI | CARGO_HOME | CARGO_TERM_COLOR) ;;
        RUSTUP_HOME | RUSTUP_TOOLCHAIN | XDG_CACHE_HOME | ADKOS_*) ;;
        *) return 1 ;;
    esac
}
for name in $(awk 'BEGIN { for (name in ENVIRON) print name }'); do
    kept "$name" || unset "$name" 2> /dev/null || true
done
exec sudo --preserve-env unshare --net --mount -- sh -c '
    set -eu
    ip link set lo up
    mount -t tmpfs -o mode=755 none /run
    uid=$1 gid=$2 user=$3 home=$4 path=$5
    shift 5
    read_only() {
        if [ -e "$1" ]; then
            mount --bind "$1" "$1"
            mount -o remount,bind,ro "$1"
        fi
    }
    cargo_home=${CARGO_HOME:-$home/.cargo}
    read_only .git
    read_only "$cargo_home/bin"
    read_only "$cargo_home/registry"
    read_only "$cargo_home/git"
    read_only "${RUSTUP_HOME:-$home/.rustup}"
    exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
        env -u SUDO_COMMAND -u SUDO_USER -u SUDO_UID -u SUDO_GID -u SUDO_HOME \
        -u MAIL -u SHELL -u TERM USER="$user" LOGNAME="$user" HOME="$home" \
        PATH="$path" CARGO_NET_OFFLINE=true "$@"
' offline "$(id -u)" "$(id -g)" "$(id -un)" "$HOME" "$PATH" "$@"
