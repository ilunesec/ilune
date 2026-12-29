#!/usr/bin/env bash
# Checks the release packaging that .github/workflows/package.yml tries with a snapshot:
#   - with --pins, prints the GoReleaser and Syft pins of release.yml as step outputs, so that the
#     workflow tries the versions a release uses
#   - otherwise, checks the packages in a GoReleaser output folder: one archive for each system a
#     release supports, each with its binary and license texts, each with an SBOM, and all of them
#     matching checksums.txt
#
# Usage: tools/check-release.sh --pins | DIST
set -euo pipefail

# Prints name=value for the one line of release.yml that sets key to a value matching pattern.
pin() {
  local name=$1 key=$2 pattern=$3 found
  found=$(sed -nE "s/^ +$key: ($pattern)\$/\\1/p" "$workflow")
  if [[ -z "$found" || "$found" == *$'\n'* ]]; then
    echo "check-release: expected one \"$key\" pin in $workflow, found: ${found:-none}" >&2
    return 1
  fi
  echo "$name=$found"
}

fail() {
  echo "check-release: $*" >&2
  failed=1
}

# Checks that the archive holds each member and that none is empty.
check_members() {
  local archive=$1 member bytes
  shift
  local read=(tar -xOzf)
  if [[ "$archive" == *.zip ]]; then read=(unzip -p); fi
  for member in "$@"; do
    if ! bytes=$("${read[@]}" "$dist/$archive" "$member" | wc -c) || ((bytes == 0)); then
      fail "$archive has no $member, or an empty one"
    fi
  done
}

if [[ "${1:-}" == "--pins" ]]; then
  workflow="$(git rev-parse --show-toplevel)/.github/workflows/release.yml"
  pin goreleaser version 'v[0-9]+\.[0-9]+\.[0-9]+'
  pin syft SYFT_VERSION '[0-9]+\.[0-9]+\.[0-9]+'
  pin syft-sha256 SYFT_SHA256 '[0-9a-f]{64}'
  exit
fi

if (($# != 1)); then
  echo "usage: tools/check-release.sh --pins | DIST" >&2
  exit 2
fi
dist=$1
for file in metadata.json checksums.txt; do
  if [[ ! -f "$dist/$file" ]]; then
    echo "check-release: $dist/$file is missing" >&2
    exit 1
  fi
done
version=$(jq -er .version "$dist/metadata.json")

# The systems a release supports. A change to the targets in .goreleaser.yaml changes this list.
archives=()
for system in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
  archives+=("ilune_${version}_$system.tar.gz")
done
for system in windows_amd64 windows_arm64; do
  archives+=("ilune_${version}_$system.zip")
done
for system in linux_amd64 linux_arm64; do
  archives+=("ilune-server_${version}_$system.tar.gz")
done

failed=0
for archive in "${archives[@]}"; do
  if [[ ! -f "$dist/$archive" ]]; then
    fail "$archive is missing"
    continue
  fi
  binary=${archive%%_*}
  if [[ "$archive" == *_windows_* ]]; then binary+=.exe; fi
  check_members "$archive" "$binary" LICENSE NOTICE README.md THIRD_PARTY_LICENSES.txt
  # An SBOM without a Go module says nothing about what is in the binary.
  if ! jq -e '[.packages[].externalRefs[]?.referenceLocator
    | select(startswith("pkg:golang/"))] | length > 0' "$dist/$archive.sbom.json" >/dev/null; then
    fail "$archive has no SBOM that lists Go modules"
  fi
done

# The provenance that a release signs covers what checksums.txt lists, so it must list these
# files and no others.
want=$(printf '%s\n' "${archives[@]}" "${archives[@]/%/.sbom.json}" | LC_ALL=C sort)
listed=$(awk '{print $2}' "$dist/checksums.txt" | LC_ALL=C sort)
if ! diff <(echo "$want") <(echo "$listed") >&2; then
  fail "checksums.txt does not list the expected files (< expected, > listed)"
fi
if ! (cd "$dist" && sha256sum --check --strict --quiet checksums.txt) >&2; then
  fail "a file does not match checksums.txt"
fi

if ((failed == 0)); then
  echo "check-release: ${#archives[@]} archives, their license texts, SBOMs and checksums are right"
fi
exit "$failed"
