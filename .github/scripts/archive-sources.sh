#!/bin/sh
# Keeps every crates.io package that any lock file of main has named, as the
# original `.crate` file, in the releases `sources-<year>[-<n>]`. Each file is
# checked against the SHA-256 its lock file records before it is uploaded,
# and again by restore-sources.sh before it is used. It only downloads: no
# crate's code runs here.
#
# It reads the lock files of every commit of HEAD's history, so a run that
# was skipped or failed is made up by the next one. Needs git with full
# history, curl, sha256sum, gh and GH_TOKEN with contents: write.
set -eu

. "$(dirname "$0")/sources-common.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# shellcheck disable=SC2086
for commit in $(git rev-list HEAD -- $LOCKS); do
  for lock in $LOCKS; do
    git show "$commit:$lock" 2> /dev/null || true
  done
done | registry_packages > "$work/wanted"

held_assets > "$work/held"

year=$(date -u +%Y)
tag=$(source_tags | grep "^sources-$year" | sort -V | tail -n 1 || true)
count=0
[ -z "$tag" ] || count=$(release_assets "$tag" | wc -l)

uploaded=0
while read -r name version sum; do
  asset=$(asset_name "$name" "$version")
  if grep -qxF "$asset" "$work/held"; then
    continue
  fi
  download "https://static.crates.io/crates/$name/$name-$version.crate" "$sum" "$work/$asset"
  if [ -z "$tag" ] || [ "$count" -ge "$ASSETS_PER_RELEASE" ]; then
    tag=$(next_tag "$year" "$tag")
    gh release create "$tag" --repo "$GITHUB_REPOSITORY" --prerelease --latest=false \
      --title "$tag: crate sources, not an adkos release" \
      --notes "The crates.io packages that adkos's lock files use, kept so that any commit of main still builds if crates.io withdraws a version. See docs/dependencies.md."
    count=0
  fi
  gh release upload "$tag" --repo "$GITHUB_REPOSITORY" "$work/$asset"
  rm "$work/$asset"
  echo "$asset" >> "$work/held"
  count=$((count + 1))
  uploaded=$((uploaded + 1))
done < "$work/wanted"

echo "sources: $(wc -l < "$work/wanted") packages named, $uploaded uploaded"
