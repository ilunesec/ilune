#!/usr/bin/env bats
# Tests for tools/check-release.sh, on a small made-up GoReleaser output folder.

readonly version=0.0.0-SNAPSHOT-abc1234
readonly linux="ilune_${version}_linux_amd64.tar.gz"

checksums() {
  (cd "$dist" && sha256sum -- *.tar.gz *.zip *.sbom.json >checksums.txt)
}

setup() {
  # The script reads the release targets from the repository it runs in.
  cd "$BATS_TEST_DIRNAME/.." || return 1
  script="$BATS_TEST_DIRNAME/check-release.sh"
  dist="$BATS_TEST_TMPDIR/dist"
  src="$BATS_TEST_TMPDIR/src"
  mkdir -p "$dist" "$src"
  touch "$src/LICENSE" "$src/NOTICE" "$src/THIRD_PARTY_LICENSES.txt"
  echo "{\"version\":\"$version\"}" >"$dist/metadata.json"
  local name
  for name in ilune_"$version"_{linux,darwin}_{amd64,arm64}.tar.gz \
    ilune-server_"$version"_linux_{amd64,arm64}.tar.gz; do
    tar -czf "$dist/$name" -C "$src" LICENSE NOTICE THIRD_PARTY_LICENSES.txt
    echo sbom >"$dist/$name.sbom.json"
  done
  for name in ilune_"$version"_windows_{amd64,arm64}.zip; do
    (cd "$src" && zip -q "$dist/$name" -- *)
    echo sbom >"$dist/$name.sbom.json"
  done
  checksums
}

@test "passes when every package is complete" {
  run "$script" "$dist"
  [ "$status" -eq 0 ]
}

@test "fails when a target has no archive" {
  rm "$dist/ilune_${version}_windows_arm64.zip"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"windows_arm64.zip is missing"* ]]
}

@test "fails when an archive has no license texts" {
  tar -czf "$dist/$linux" -C "$src" LICENSE NOTICE
  checksums
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"$linux has no THIRD_PARTY_LICENSES.txt"* ]]
}

@test "fails when an archive has no SBOM" {
  rm "$dist/$linux.sbom.json"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"$linux has no SBOM"* ]]
}

@test "fails when a file does not match its checksum" {
  echo changed >>"$dist/$linux.sbom.json"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"does not match checksums.txt"* ]]
}

@test "fails when checksums.txt leaves out an archive but lists its SBOM" {
  sed -i "/$linux\$/d" "$dist/checksums.txt"
  run "$script" "$dist"
  [ "$status" -eq 1 ]
  [[ "$output" == *"checksums.txt does not list $linux"* ]]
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

@test "--pins fails when a pin is missing or doubled" {
  release_yml "          version: v4.5.6" "          version: v4.5.7"
  run "$script" --pins
  [ "$status" -eq 1 ]
  [[ "$output" == *'expected one "version" pin'* ]]
}
