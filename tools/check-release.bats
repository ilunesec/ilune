#!/usr/bin/env bats
# Tests for tools/check-release.sh, on a small made-up GoReleaser output folder.

bats_require_minimum_version 1.5.0

readonly version=0.0.0-SNAPSHOT-abc1234
readonly members=(LICENSE NOTICE README.md THIRD_PARTY_LICENSES.txt)

# Writes one archive holding the binary and the given members, and its SBOM.
package() {
  local name=$1 binary=$2 member
  shift 2
  local src="$BATS_TEST_TMPDIR/src"
  mkdir -p "$src"
  for member in "$binary" "$@"; do echo "$member" >"$src/$member"; done
  rm -f "$dist/$name"
  if [[ "$name" == *.zip ]]; then
    (cd "$src" && zip -q "$dist/$name" "$binary" "$@")
  else
    tar -czf "$dist/$name" -C "$src" "$binary" "$@"
  fi
  echo '{"packages":[{"externalRefs":[{"referenceLocator":"pkg:golang/example.com/a@v1"}]}]}' \
    >"$dist/$name.sbom.json"
}

checksums() {
  (cd "$dist" && sha256sum -- *.tar.gz *.zip *.sbom.json >checksums.txt)
}

setup() {
  script="$BATS_TEST_DIRNAME/check-release.sh"
  dist="$BATS_TEST_TMPDIR/dist"
  mkdir -p "$dist"
  echo "{\"version\":\"$version\"}" >"$dist/metadata.json"
  local system
  for system in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
    package "ilune_${version}_$system.tar.gz" ilune "${members[@]}"
  done
  for system in windows_amd64 windows_arm64; do
    package "ilune_${version}_$system.zip" ilune.exe "${members[@]}"
  done
  for system in linux_amd64 linux_arm64; do
    package "ilune-server_${version}_$system.tar.gz" ilune-server "${members[@]}"
  done
  checksums
}

@test "passes when every package is complete" {
  run "$script" "$dist"
  [ "$status" -eq 0 ]
  [[ "$output" == *"8 archives"* ]]
}

@test "fails when a system has no archive" {
  rm "$dist/ilune_${version}_windows_arm64.zip"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"ilune_${version}_windows_arm64.zip is missing"* ]]
}

@test "fails when an archive has no license texts" {
  package "ilune_${version}_windows_amd64.zip" ilune.exe LICENSE NOTICE README.md
  checksums
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"windows_amd64.zip has no THIRD_PARTY_LICENSES.txt"* ]]
}

@test "fails when a license text is empty" {
  local src="$BATS_TEST_TMPDIR/src"
  : >"$src/NOTICE"
  tar -czf "$dist/ilune_${version}_linux_amd64.tar.gz" -C "$src" ilune "${members[@]}"
  checksums
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"linux_amd64.tar.gz has no NOTICE, or an empty one"* ]]
}

@test "fails when an SBOM lists no Go module" {
  echo '{"packages":[]}' >"$dist/ilune_${version}_linux_arm64.tar.gz.sbom.json"
  checksums
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"linux_arm64.tar.gz has no SBOM that lists Go modules"* ]]
}

@test "fails when a file does not match its checksum" {
  echo changed >>"$dist/ilune_${version}_darwin_amd64.tar.gz.sbom.json"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"a file does not match checksums.txt"* ]]
}

@test "fails when checksums.txt leaves out a file" {
  sed -i '/darwin_arm64.tar.gz.sbom.json/d' "$dist/checksums.txt"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"does not list the expected files"* ]]
}

@test "fails when GoReleaser wrote nothing" {
  run "$script" "$BATS_TEST_TMPDIR/none"
  [ "$status" -eq 1 ]
  [[ "$output" == *"metadata.json is missing"* ]]
}

@test "without a folder is a usage error" {
  run "$script"
  [ "$status" -eq 2 ]
}

# A repository of its own, so that --pins reads the release.yml written here.
release_yml() {
  cd "$BATS_TEST_TMPDIR" || return 1
  git init -q
  mkdir -p .github/workflows
  printf '%s\n' "$@" >.github/workflows/release.yml
}

@test "--pins prints the release's GoReleaser and Syft pins" {
  sha=$(printf 'a%.0s' {1..64})
  release_yml "      version:" "          SYFT_VERSION: 1.2.3" "          SYFT_SHA256: $sha" \
    "          version: v4.5.6"
  run "$script" --pins
  [ "$status" -eq 0 ]
  [ "$output" = "$(printf 'goreleaser=v4.5.6\nsyft=1.2.3\nsyft-sha256=%s' "$sha")" ]
}

@test "--pins fails when a pin is missing" {
  release_yml "          version: v4.5.6"
  run "$script" --pins
  [ "$status" -eq 1 ]
  [[ "$output" == *'expected one "SYFT_VERSION" pin'* ]]
}

@test "--pins fails when a pin appears twice" {
  release_yml "          version: v4.5.6" "          version: v4.5.7"
  run "$script" --pins
  [ "$status" -eq 1 ]
  [[ "$output" == *'expected one "version" pin'* ]]
}
