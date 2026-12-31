#!/usr/bin/env bash
# Checks the container set-up:
#   - hadolint lints the Dockerfile
#   - Checkov checks the Dockerfile and the OpenAPI contract, and scans Compose for secrets (it
#     has no other Compose checks)
#   - with --image, Trivy scans built images for fixable HIGH and CRITICAL vulnerabilities
# The pre-commit hook and CI both call this, so the versions are pinned here once, by image digest.
# Dependabot does not see them. Update the tags and digests by hand, and keep each release at least
# 7 days old.
#
# Usage: tools/check-docker.sh [--image IMAGE...]
set -euo pipefail

readonly HADOLINT_SHA="sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d"
readonly CHECKOV_SHA="sha256:bfe9d70bb7f044aba49bd99675813445f106dee6072da583f51008cb667f3a63"
readonly TRIVY_SHA="sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
readonly HADOLINT="hadolint/hadolint:v2.15.1@${HADOLINT_SHA}"
readonly CHECKOV="bridgecrew/checkov:3.4.3@${CHECKOV_SHA}"
readonly TRIVY="aquasec/trivy:0.76.2@${TRIVY_SHA}"

cd "$(git rev-parse --show-toplevel)"

if [[ "${1:-}" == "--image" ]]; then
  shift
  if (($# == 0)); then
    echo "check-docker: --image needs at least one image to scan" >&2
    exit 2
  fi
  # Trivy scans a saved copy of each image, so it needs no Docker socket (whose path and group
  # differ between hosts). The copy is named after the image, so the report shows which image it is.
  # It is readable by any user, because rootless Docker maps the caller to another user. The private
  # temporary folder keeps it from other users. Trivy runs as the caller, so its cache belongs to
  # the caller. The cache lasts between runs, so the database is not fetched each time.
  cache="${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}"
  mkdir -p "$cache"
  saved=$(mktemp -d)
  trap 'rm -r -- "$saved"' EXIT
  failed=0
  for image in "$@"; do
    echo "== trivy $image"
    tar="${image//[^A-Za-z0-9._-]/_}.tar"
    if ! docker save -o "$saved/$tar" "$image"; then
      echo "check-docker: could not save $image to scan it" >&2
      failed=1
      continue
    fi
    chmod a+r "$saved/$tar"
    docker run --rm --user "$(id -u):$(id -g)" \
      -v "$saved/$tar:/scan/$tar:ro" -v "$cache:/cache" \
      -e TRIVY_CACHE_DIR=/cache -e HOME=/tmp \
      "$TRIVY" image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
      --exit-code 1 --input "/scan/$tar" || failed=1
  done
  # Every image is scanned before failing, so one report lists them all.
  exit "$failed"
fi

echo "== hadolint deploy/Dockerfile"
docker run --rm -i "$HADOLINT" <deploy/Dockerfile

echo "== checkov"
docker run --rm -v "$PWD:/src:ro" -w /src "$CHECKOV" --quiet --compact \
  -f deploy/Dockerfile -f deploy/compose.yaml -f deploy/compose.build.yaml -f api/openapi.yaml
