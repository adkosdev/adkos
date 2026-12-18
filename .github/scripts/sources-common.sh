# Shared by archive-sources.sh and restore-sources.sh; sourced, not run.
# shellcheck shell=sh

LOCKS="Cargo.lock fuzz/Cargo.lock loom/Cargo.lock"
# GitHub refuses more assets than this in one release.
ASSETS_PER_RELEASE=1000

# Reads lock files on stdin and prints `name version checksum` for each
# crates.io package, once.
registry_packages() {
  awk '
    function flush() {
      if (source == "\"registry+https://github.com/rust-lang/crates.io-index\"" && sum != "")
        print name, version, sum
      name = version = source = sum = ""
    }
    /^\[\[package\]\]/ { flush() }
    /^name = "/        { name = $3 }
    /^version = "/     { version = $3 }
    /^source = "/      { source = $3 }
    /^checksum = "/    { sum = $3 }
    END                { flush() }
  ' | tr -d '"' | sort -u
}

# The release asset that holds a package. GitHub rewrites `+` in asset names,
# so build metadata in a version is kept with `_` instead.
asset_name() {
  echo "$1-$2.crate" | tr '+' '_'
}

# Downloads $1 to $3 and fails unless its SHA-256 is $2.
download() {
  curl --silent --show-error --fail --location --retry 3 --retry-all-errors --max-time 120 --output "$3" "$1"
  echo "$2  $3" | sha256sum --check --quiet
}

# The tags of the releases that hold sources, from the repository's tags.
source_tags() {
  git ls-remote --tags --refs "https://github.com/$GITHUB_REPOSITORY" 'sources-*' \
    | sed 's|.*refs/tags/||'
}

# The asset names of the release tagged $1, all of them.
release_assets() {
  id=$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$1" --jq .id)
  gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$id/assets?per_page=100" --jq '.[].name'
}

# Every asset name any sources release holds.
held_assets() {
  for tag in $(source_tags); do
    release_assets "$tag"
  done
}

# The release to open after $2 (empty if none) in year $1:
# sources-<year>, then sources-<year>-2, sources-<year>-3...
next_tag() {
  case "$2" in
    "") echo "sources-$1" ;;
    "sources-$1") echo "sources-$1-2" ;;
    *) echo "sources-$1-$((${2##*-} + 1))" ;;
  esac
}
