#!/bin/sh
# Checks that offline.sh isolates what it runs: no network, no process of
# the runner in sight, and nothing written that a later step would use; and
# that the variables and the exit status get through. Set ADKOS_PROBE to
# `a b` to run it, and see offline.sh.
set -eu
offline="$(dirname "$0")/offline.sh"
fail() {
    echo "::error::offline.sh: $1"
    exit 1
}

for url in https://crates.io https://1.1.1.1; do
    status=0
    "$offline" curl -sS --max-time 5 "$url" > /dev/null || status=$?
    case $status in
        6 | 7) ;;
        *) fail "curl $url exited with $status, not 6 or 7" ;;
    esac
done

# shellcheck disable=SC2016
[ "$("$offline" sh -c 'echo "$ADKOS_PROBE"')" = "a b" ] || fail "ADKOS_PROBE did not arrive"
if OTHER_PROBE=1 "$offline" printenv OTHER_PROBE; then
    fail "it passes a variable it does not name"
fi

# $$ is this script, a process of the same user outside the sandbox.
if "$offline" test -e "/proc/$$/root/etc"; then
    fail "it shows the processes outside"
fi
if "$offline" sudo -n true 2> /dev/null; then
    fail "sudo works inside"
fi
[ "$("$offline" id -G)" = "$(id -g)" ] || fail "it keeps supplementary groups"
"$offline" findmnt -n -O ro / > /dev/null || fail "the system is writable"

probe=offline-probe.$$
"$offline" sh -c '
    echo "exit 0" > .github/scripts/offline.sh
    for directory in . .git .cargo .github/scripts "$HOME" /tmp /dev/shm target; do
        echo written > "$directory/$1"
    done
' offline-test "$probe"
grep -q unshare "$offline" || fail "it let the command rewrite offline.sh"
for directory in . .git .cargo .github/scripts "$HOME" /tmp /dev/shm; do
    [ ! -e "$directory/$probe" ] || fail "it kept a file written in $directory"
done
[ -e "target/$probe" ] || fail "it lost a file written in target"
rm "target/$probe"

status=0
"$offline" sh -c 'mkdir /tmp/a && touch /tmp/a/b && chmod a-w /tmp/a && exit 7' || status=$?
[ "$status" -eq 7 ] || fail "it exited with $status, not the command's 7"
