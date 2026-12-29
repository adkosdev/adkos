#!/bin/sh
# Runs apt-get as root for at most <seconds>. If it fails, the first mirror
# of the runner's list goes last, so the next try of retry.sh asks another
# one. apt itself leaves a mirror only when it answers with an error or not
# at all, not when it is slow. Every mirror's packages are held to the same
# signed index, so none is trusted more than another.
set -eu
if [ "$#" -lt 2 ]; then
    echo "usage: apt.sh <seconds> <apt-get argument>..." >&2
    exit 2
fi
seconds=$1
shift
sudo timeout -k 10 "$seconds" apt-get "$@" && exit 0
mirrors=/etc/apt/apt-mirrors.txt
if [ -s "$mirrors" ]; then
    rotated=$({ tail -n +2 "$mirrors"; head -n 1 "$mirrors"; } |
        awk '{ printf "%s\tpriority:%d\n", $1, NR }')
    echo "$rotated" | sudo tee "$mirrors"
fi
exit 1
