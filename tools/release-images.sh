#!/usr/bin/env bash
# The container image steps of a release, which release.yml calls in this order:
#
#   check  stops unless deploy/compose.yaml names VERSION and installs download the images, and
#          if an image of VERSION exists for another commit
#   build  builds the server and scanner images for both platforms and scans them
#   push   uploads them under the commit and writes their digests to GITHUB_OUTPUT
#   tag    gives the signed images their version tags
#
# A run that failed can start again at any point. An image that already has its version tag is
# taken as it is if it is signed for the commit, so a version tag is never moved.
#
# Usage: tools/release-images.sh check|build|push|tag REGISTRY VERSION COMMIT
set -euo pipefail
# Without this, a failure inside $( ) does not stop the script, and a registry that cannot be read
# would look like a missing image.
shopt -s inherit_errexit

readonly IMAGES=(ilune-server ilune)
readonly ARCHES=(amd64 arm64)
readonly REPOSITORY="${GITHUB_REPOSITORY:-ilunesec/ilune}"

die() {
  echo "release-images: $*" >&2
  exit 1
}

# digest_of prints the digest of a tag, or nothing if the registry has no such tag. Any other
# answer stops the release, because a tag that cannot be read might exist.
digest_of() {
  local out
  if out=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}' 2>&1); then
    echo "$out"
  elif ! grep -qiE 'not found|manifest unknown|name unknown' <<<"$out"; then
    die "could not read $1: $out"
  fi
}

# signed checks that the release workflow signed the image for this commit.
signed() {
  gh attestation verify "oci://$1" --repo "$REPOSITORY" \
    --signer-workflow "github.com/$REPOSITORY/.github/workflows/release.yml" \
    --source-digest "$commit" >&2
}

# released prints the digest of the image that already has the version tag, or nothing.
released() {
  local digest
  digest=$(digest_of "$registry/$1:$version")
  [[ -n "$digest" ]] || return 0
  signed "$registry/$1@$digest" ||
    die "$registry/$1:$version exists and is not signed for $commit: choose another version"
  echo "$digest"
}

# check_compose compares the names too: a scanner service that names the server image would start
# the wrong program. The server image is named once and shared through a YAML anchor.
check_compose() {
  local named
  named=$(sed -nE 's#^ *image: (&[a-z-]+ )?[^ ]*/(ilune(-server)?:[^ ]+)$#\2#p' \
    deploy/compose.yaml | LC_ALL=C sort)
  [[ "$named" == "ilune-server:$version"$'\n'"ilune:$version" ]] ||
    die "deploy/compose.yaml must name version $version for ilune-server and ilune, but names:" \
      "${named//$'\n'/ }"
}

# check_downloads refuses what makes an install build from source instead of downloading the
# release.
check_downloads() {
  ! grep -qE '^ *pull_policy:' deploy/compose.yaml ||
    die "remove pull_policy from deploy/compose.yaml, so that Compose downloads the images"
  ! grep -qF compose.build.yaml deploy/scanner/start.sh ||
    die "deploy/scanner/start.sh still names compose.build.yaml"
}

# fetch gets one platform of a released image, to scan it again.
fetch() {
  local ref="$registry/$1" platform
  platform=$(docker buildx imagetools inspect "$ref@$2" --format \
    '{{range .Manifest.Manifests}}{{.Platform.Architecture}} {{.Digest}}{{println}}{{end}}' |
    awk -v arch="$3" '$1 == arch {print $2}')
  [[ -n "$platform" ]] || die "$ref@$2 has no image for $3"
  docker pull "$ref@$platform"
  docker tag "$ref@$platform" "$1:release-$3"
}

build_one() {
  local name=$1 arch=$2 date target=()
  [[ "$name" == ilune-server ]] || target=(--target scanner)
  date=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ "$commit")
  docker build --platform "linux/$arch" -f deploy/Dockerfile ${target[@]+"${target[@]}"} \
    --provenance=false \
    --build-arg "ILUNE_VERSION=$version" --build-arg "ILUNE_COMMIT=$commit" \
    --build-arg "ILUNE_COMMIT_DATE=$date" \
    --label "org.opencontainers.image.source=https://github.com/$REPOSITORY" \
    --label "org.opencontainers.image.revision=$commit" \
    --label "org.opencontainers.image.version=$version" \
    -t "$name:release-$arch" .
}

build() {
  local name arch digest built=()
  for name in "${IMAGES[@]}"; do
    digest=$(released "$name")
    for arch in "${ARCHES[@]}"; do
      if [[ -n "$digest" ]]; then
        fetch "$name" "$digest" "$arch"
      else
        build_one "$name" "$arch"
      fi
      built+=("$name:release-$arch")
    done
  done
  tools/check-docker.sh --image "${built[@]}"
}

push() {
  local name arch digest ref tags
  for name in "${IMAGES[@]}"; do
    ref="$registry/$name"
    digest=$(released "$name")
    if [[ -z "$digest" ]]; then
      tags=()
      for arch in "${ARCHES[@]}"; do
        docker tag "$name:release-$arch" "$ref:$commit-$arch"
        docker push "$ref:$commit-$arch"
        tags+=("$ref:$commit-$arch")
      done
      docker buildx imagetools create -t "$ref:$commit" "${tags[@]}"
      digest=$(digest_of "$ref:$commit")
      [[ -n "$digest" ]] || die "$ref:$commit is missing after its upload"
    fi
    echo "$name=$digest" >>"${GITHUB_OUTPUT:-/dev/stdout}"
  done
}

tag() {
  local name digest ref
  for name in "${IMAGES[@]}"; do
    ref="$registry/$name"
    digest=$(released "$name")
    [[ -z "$digest" ]] || continue
    digest=$(digest_of "$ref:$commit")
    [[ -n "$digest" ]] || die "$ref:$commit was not uploaded"
    signed "$ref@$digest" || die "$ref@$digest is not signed for $commit"
    docker buildx imagetools create -t "$ref:$version" "$ref@$digest"
    [[ "$(digest_of "$ref:$version")" == "$digest" ]] ||
      die "$ref:$version is not the image that was signed"
  done
}

(($# == 4)) || die "usage: release-images.sh check|build|push|tag REGISTRY VERSION COMMIT"
command=$1 registry=$2 version=$3 commit=$4
readonly registry version commit
cd "$(git rev-parse --show-toplevel)"

case "$command" in
check)
  check_compose
  check_downloads
  for name in "${IMAGES[@]}"; do
    digest=$(released "$name")
  done
  ;;
build | push | tag) "$command" ;;
*) die "unknown command $command" ;;
esac
