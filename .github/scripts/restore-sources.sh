#!/bin/sh
# Unpacks, into <directory>, every crates.io package that the lock files of
# this checkout name, taken from the `sources-*` releases instead of
# crates.io. Each `.crate` is checked against the SHA-256 its lock file
# records before it is unpacked; Cargo checks that sum again on every build.
# Then point Cargo at <directory> (see docs/dependencies.md) and build with
# --offline.
#
# Usage: restore-sources.sh <directory>
# Needs git, curl, sha256sum and tar; GITHUB_REPOSITORY defaults to
# adkosdev/adkos.
set -eu

: "${GITHUB_REPOSITORY:=adkosdev/adkos}"
. "$(dirname "$0")/sources-common.sh"

target=$1
mkdir -p "$target"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# shellcheck disable=SC2086
cat $LOCKS | registry_packages > "$work/wanted"
tags=$(source_tags)

while read -r name version sum; do
  asset=$(asset_name "$name" "$version")
  found=
  for tag in $tags; do
    if download "https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/$asset" \
      "$sum" "$work/$asset" 2> /dev/null; then
      found=yes
      break
    fi
  done
  if [ -z "$found" ]; then
    echo "restore: $asset is in no sources release" >&2
    exit 1
  fi
  mkdir -p "$target/$name-$version"
  tar -xzf "$work/$asset" -C "$target/$name-$version" --strip-components 1
  printf '{"files":{},"package":"%s"}' "$sum" > "$target/$name-$version/.cargo-checksum.json"
  rm "$work/$asset"
done < "$work/wanted"

echo "restore: $(wc -l < "$work/wanted") packages in $target"
