#!/usr/bin/env bats
# Tests for tools/release-images.sh against a real, throwaway registry in Docker, with two tiny
# images. Two boundaries are faked: the scan, which fails the image named in FAIL_SCAN, and
# `gh attestation verify`, which accepts what `sign` recorded.

bats_require_minimum_version 1.5.0

readonly REGISTRY_IMAGE="registry:3.1.4@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a"

setup_file() {
  export CONTAINER="ilune-test-release-registry-$$"
  docker run -d --name "$CONTAINER" -p 127.0.0.1::5000 "$REGISTRY_IMAGE" >/dev/null
  PORT=$(docker port "$CONTAINER" 5000/tcp | head -n 1)
  export PORT=${PORT##*:}
  for _ in {1..50}; do
    curl -sf "http://127.0.0.1:$PORT/v2/" >/dev/null && return 0
    sleep 0.2
  done
  echo "the test registry did not start" >&2
  return 1
}

teardown_file() {
  docker rm --force --volumes "$CONTAINER" >/dev/null
  docker images --format '{{.Repository}}:{{.Tag}}' |
    grep -E "^localhost:$PORT/|^ilune(-server)?:release-" |
    xargs -r docker rmi >/dev/null
}

setup() {
  registry="localhost:$PORT/test$BATS_TEST_NUMBER"
  repo="$BATS_TEST_TMPDIR/repo"
  export SIGNED="$BATS_TEST_TMPDIR/signed"
  : >"$SIGNED"
  mkdir -p "$repo/tools" "$repo/deploy" "$BATS_TEST_TMPDIR/bin"
  cp "$BATS_TEST_DIRNAME/release-images.sh" "$repo/tools/"
  cat >"$repo/tools/check-docker.sh" <<'EOF'
#!/usr/bin/env bash
echo "scanned: $*"
[[ -z "${FAIL_SCAN:-}" || " $* " != *" $FAIL_SCAN "* ]]
EOF
  cat >"$repo/deploy/Dockerfile" <<'EOF'
FROM scratch AS scanner
COPY file /ilune
FROM scratch
COPY server-file /ilune-server
EOF
  cat >"$BATS_TEST_TMPDIR/bin/gh" <<'EOF'
#!/usr/bin/env bash
# gh attestation verify oci://IMAGE@DIGEST ... --source-digest COMMIT
grep -qxF "${3##*@} ${!#}" "$SIGNED"
EOF
  chmod +x "$repo/tools/check-docker.sh" "$BATS_TEST_TMPDIR/bin/gh"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  cd "$repo" || return 1
  compose_version 1.0.0
  mkdir -p deploy/scanner
  touch deploy/scanner/start.sh
  git init -q
  git config user.name test
  git config user.email test@example.test
  new_commit
}

compose_version() {
  cat >deploy/compose.yaml <<EOF
services:
  dex-certs:
    image: &server-image ghcr.io/example/ilune-server:$1
  ilune-server:
    image: *server-image
  ilune-scanner:
    image: ghcr.io/example/ilune:$1
EOF
}

new_commit() {
  echo "$RANDOM$RANDOM" >file
  cp file server-file
  git add -A
  git commit -qm change
  commit=$(git rev-parse HEAD)
}

release() {
  tools/release-images.sh "$1" "$registry" 1.0.0 "$commit"
}

# sign stands for the attestation steps of the workflow, which run between push and tag.
sign() {
  local name
  for name in ${1:-ilune-server ilune}; do
    echo "$(digest "$name:$commit") $commit" >>"$SIGNED"
  done
}

digest() {
  docker buildx imagetools inspect "$registry/$1" --format '{{.Manifest.Digest}}'
}

run_release() {
  release build
  release push
  sign
  release tag
}

no_version_tags() {
  run ! digest ilune-server:1.0.0
  run ! digest ilune:1.0.0
}

@test "a release uploads both images for both platforms and tags what was signed" {
  release check
  run_release
  for name in ilune-server ilune; do
    [ "$(digest "$name:1.0.0")" = "$(digest "$name:$commit")" ]
    run docker buildx imagetools inspect "$registry/$name:1.0.0"
    [[ "$output" == *linux/amd64* && "$output" == *linux/arm64* ]]
  done
}

@test "a version that compose.yaml does not name stops before anything is built" {
  compose_version 1.0.1
  run release check
  [ "$status" -eq 1 ]
  [[ "$output" == *"must name version 1.0.0"* ]]
}

@test "a compose.yaml that names the server image for the scanner is refused" {
  sed -i 's#example/ilune:#example/ilune-server:#' deploy/compose.yaml
  run release check
  [ "$status" -eq 1 ]
  [[ "$output" == *"for ilune-server and ilune"* ]]
}

# Each of these lines makes an install build from source instead of downloading the release.
@test "a compose.yaml that never downloads its images is refused" {
  sed -i 's#^  ilune-server:#&\n    pull_policy: never#' deploy/compose.yaml
  run release check
  [ "$status" -eq 1 ]
  [[ "$output" == *"remove pull_policy"* ]]
}

@test "a start.sh that still builds from source is refused" {
  echo 'docker compose -f compose.yaml -f compose.build.yaml' >deploy/scanner/start.sh
  run release check
  [ "$status" -eq 1 ]
  [[ "$output" == *"start.sh still names compose.build.yaml"* ]]
}

@test "a scan that fails leaves the registry untouched, and the next run releases" {
  FAIL_SCAN=ilune:release-arm64 run release build
  [ "$status" -eq 1 ]
  no_version_tags
  run ! digest "ilune-server:$commit"
  run_release
  digest ilune:1.0.0
}

@test "a run that stopped after the upload starts over" {
  release build
  release push
  no_version_tags
  run_release
  [ "$(digest ilune:1.0.0)" = "$(digest "ilune:$commit")" ]
}

@test "an image without its signature gets no version tag" {
  release build
  release push
  run release tag
  [ "$status" -eq 1 ]
  [[ "$output" == *"is not signed"* ]]
  no_version_tags
}

# Stops the first run after the server has its version tag and before the scanner has one.
stop_half_tagged() {
  release build
  release push
  sign ilune-server
  run ! release tag
  server=$(digest ilune-server:1.0.0)
  run ! digest ilune:1.0.0
}

@test "a run that stopped after one version tag keeps that image and finishes" {
  stop_half_tagged
  # Building the server again would now fail: only the registry still has its file.
  mv server-file gone
  run release build
  [ "$status" -eq 0 ]
  [[ "$output" == *"scanned: --image ilune-server:release-amd64 ilune-server:release-arm64"* ]]
  release push
  sign ilune
  release tag
  [ "$(digest ilune-server:1.0.0)" = "$server" ]
  digest ilune:1.0.0
}

@test "the same version from another commit is refused" {
  stop_half_tagged
  new_commit
  for step in check build push tag; do
    run release "$step"
    [ "$status" -eq 1 ]
    [[ "$output" == *"choose another version"* ]]
  done
  [ "$(digest ilune-server:1.0.0)" = "$server" ]
}

@test "a released image that now fails the scan stops the run" {
  stop_half_tagged
  FAIL_SCAN=ilune-server:release-amd64 run release build
  [ "$status" -eq 1 ]
  run ! digest ilune:1.0.0
}

@test "a registry that cannot be read stops the run" {
  registry=localhost:9/test
  run release check
  [ "$status" -eq 1 ]
  [[ "$output" == *"could not read"* ]]
}
