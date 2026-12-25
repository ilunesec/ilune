#!/usr/bin/env bats
# Tests for tools/check-docker.sh. A fake docker, first on PATH, logs each call and fails the
# tool or image named in FAIL (hadolint, checkov, or trivy:IMAGE).

bats_require_minimum_version 1.5.0

setup() {
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/tools" "$repo/deploy" "$BATS_TEST_TMPDIR/bin" "$BATS_TEST_TMPDIR/tmp"
  cp "$BATS_TEST_DIRNAME/check-docker.sh" "$repo/tools/"
  touch "$repo/deploy/Dockerfile"
  cd "$repo" || return 1
  git init -q
  cat >"$BATS_TEST_TMPDIR/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$BATS_TEST_TMPDIR/docker.log"
saved="$BATS_TEST_TMPDIR/saved-image"
case "$1" in
  save)
    [[ "${FAIL:-}" == "save:$4" ]] && exit 1
    : >"$3"
    printf '%s' "$4" >"$saved"
    ;;
  run)
    for arg in "$@"; do
      case "$arg" in
        hadolint/*) [[ "${FAIL:-}" == hadolint ]] && exit 1 ;;
        bridgecrew/*) [[ "${FAIL:-}" == checkov ]] && exit 1 ;;
        aquasec/*) [[ "${FAIL:-}" == "trivy:$(cat "$saved")" ]] && exit 1 ;;
      esac
    done
    ;;
esac
exit 0
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/docker"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  export TMPDIR="$BATS_TEST_TMPDIR/tmp"
  export TRIVY_CACHE_DIR="$BATS_TEST_TMPDIR/cache"
}

@test "--image without an image is a usage error" {
  run tools/check-docker.sh --image
  [ "$status" -eq 2 ]
  [[ "$output" == *"--image needs at least one image to scan"* ]]
}

@test "passes when every image is clean" {
  run tools/check-docker.sh --image one:1 two:2
  [ "$status" -eq 0 ]
  [ "$(grep -c '^run .*aquasec/trivy' "$BATS_TEST_TMPDIR/docker.log")" -eq 2 ]
}

@test "scans every image before failing when the first one fails" {
  FAIL=trivy:one:1 run tools/check-docker.sh --image one:1 two:2
  [ "$status" -eq 1 ]
  [[ "$output" == *"== trivy two:2"* ]]
  [ "$(grep -c '^run .*aquasec/trivy' "$BATS_TEST_TMPDIR/docker.log")" -eq 2 ]
}

@test "scans a saved copy without the Docker socket and removes it afterwards" {
  run tools/check-docker.sh --image one:1
  [ "$status" -eq 0 ]
  grep -q '^save -o .*/one_1.tar one:1$' "$BATS_TEST_TMPDIR/docker.log"
  grep -q '^run .*/one_1.tar:/scan/one_1.tar:ro .*--input /scan/one_1.tar$' \
    "$BATS_TEST_TMPDIR/docker.log"
  run ! grep -q 'docker.sock' "$BATS_TEST_TMPDIR/docker.log"
  [ -z "$(ls -A "$TMPDIR")" ]
}

@test "scans the other images when one cannot be saved" {
  FAIL=save:one:1 run tools/check-docker.sh --image one:1 two:2
  [ "$status" -eq 1 ]
  [[ "$output" == *"could not save one:1 to scan it"* ]]
  [ "$(grep -c '^run .*aquasec/trivy' "$BATS_TEST_TMPDIR/docker.log")" -eq 1 ]
  grep -q 'two_2.tar$' "$BATS_TEST_TMPDIR/docker.log"
}

@test "fails when hadolint fails" {
  FAIL=hadolint run tools/check-docker.sh
  [ "$status" -ne 0 ]
}

@test "fails when Checkov fails" {
  FAIL=checkov run tools/check-docker.sh
  [ "$status" -ne 0 ]
}

@test "passes when hadolint and Checkov pass" {
  run tools/check-docker.sh
  [ "$status" -eq 0 ]
}
