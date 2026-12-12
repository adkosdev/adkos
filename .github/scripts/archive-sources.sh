#!/bin/sh
# Copies every crates.io package the lock files use into the release
# `sources-<year>`, one `<name>-<version>.tar.gz` each, skipping those any
# `sources-*` release already holds. Each archive is the package as `cargo
# vendor --versioned-dirs` unpacks it, checksums included, so a directory of
# them restores a build through source replacement. It only downloads: no
# crate's code runs here. Needs cargo, gh and GH_TOKEN with contents: write.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/vendor" "$work/out"

for workspace in root fuzz loom; do
  manifest=Cargo.toml
  [ "$workspace" = root ] || manifest="$workspace/Cargo.toml"
  cargo vendor --locked --versioned-dirs --manifest-path "$manifest" \
    "$work/vendor/$workspace" > /dev/null
done

releases=$(gh api "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
  --jq '.[] | select(.tag_name | startswith("sources-")) | .tag_name')
held=$(for tag in $releases; do
  gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name'
done)

for package in "$work"/vendor/*/*/; do
  name=$(basename "$package")
  if ! printf '%s\n' "$held" | grep -qxF "$name.tar.gz" && [ ! -e "$work/out/$name.tar.gz" ]; then
    tar -czf "$work/out/$name.tar.gz" -C "$(dirname "$package")" "$name"
  fi
done

count=$(find "$work/out" -name '*.tar.gz' | wc -l)
if [ "$count" -eq 0 ]; then
  echo "sources: every package is already archived"
  exit 0
fi

tag="sources-$(date -u +%Y)"
if ! printf '%s\n' "$releases" | grep -qxF "$tag"; then
  gh release create "$tag" --repo "$GITHUB_REPOSITORY" --prerelease --latest=false \
    --title "Crate sources $(date -u +%Y) (not an adkos release)" \
    --notes "Copies of the crates.io packages that adkos's lock files use, kept so that any commit of main still builds if crates.io withdraws a version. See docs/dependencies.md."
fi
gh release upload "$tag" --repo "$GITHUB_REPOSITORY" "$work"/out/*.tar.gz
echo "sources: archived $count packages in $tag"
