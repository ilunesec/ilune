#!/usr/bin/env bash
# For .github/workflows/package.yml, which packages a release without publishing it.
#   --pins  prints release.yml's GoReleaser and Syft pins as step outputs, so that the workflow
#           tries the versions a release uses
#   DIST    checks GoReleaser's output folder: an archive for each release target, the license
#           texts in each, an SBOM for each, and matching checksums
#
# Usage: tools/check-release.sh --pins | DIST
set -euo pipefail

root=$(git rev-parse --show-toplevel)

# Prints name=value for the only line of release.yml that sets key to a value matching pattern.
pin() {
  local found
  found=$(sed -nE "s/^ +$2: ($3)\$/\\1/p" "$root/.github/workflows/release.yml")
  if [[ -z "$found" || "$found" == *$'\n'* ]]; then
    echo "check-release: expected one \"$2\" pin in release.yml, found: ${found:-none}" >&2
    return 1
  fi
  echo "$1=$found"
}

if [[ "${1:-}" == "--pins" ]]; then
  pin goreleaser version 'v[0-9]+\.[0-9]+\.[0-9]+'
  pin syft SYFT_VERSION '[0-9]+\.[0-9]+\.[0-9]+'
  pin syft-sha256 SYFT_SHA256 '[0-9a-f]{64}'
  exit
fi

dist=${1:?usage: tools/check-release.sh --pins | DIST}
version=$(jq -er .version "$dist/metadata.json")
# releaseTargets in tools/licenses, which a test there compares with .goreleaser.yaml.
targets=$(sed -nE 's/^\t\{"([a-z-]+)", "([a-z]+)", "([a-z0-9]+)"\},$/\1 \2 \3/p' \
  "$root/tools/licenses/gomod.go")
[[ -n "$targets" ]] || { echo "check-release: found no release targets" >&2 && exit 1; }

failed=0
fail() {
  echo "check-release: $*" >&2
  failed=1
}

while read -r command goos goarch; do
  archive="${command}_${version}_${goos}_$goarch.tar.gz"
  list=(tar -tzf)
  if [[ "$goos" == windows ]]; then
    archive="${archive%.tar.gz}.zip"
    list=(unzip -Z1)
  fi
  if ! members=$("${list[@]}" "$dist/$archive"); then
    fail "$archive is missing or unreadable"
    continue
  fi
  for text in LICENSE NOTICE THIRD_PARTY_LICENSES.txt; do
    grep -qxF "$text" <<<"$members" || fail "$archive has no $text"
  done
  [[ -s "$dist/$archive.sbom.json" ]] || fail "$archive has no SBOM"
  for file in "$archive" "$archive.sbom.json"; do
    awk '{print $2}' "$dist/checksums.txt" | grep -qxF "$file" ||
      fail "checksums.txt does not list $file"
  done
done <<<"$targets"

(cd "$dist" && sha256sum --check --strict --quiet checksums.txt) >&2 ||
  fail "a file does not match checksums.txt"
exit "$failed"
