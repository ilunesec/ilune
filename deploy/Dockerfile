# The version that ilune-server --version, ilune --version and the health report show. The image has
# no git history, so Compose passes these from the checkout (docs/operate/upgrade.md). If they are
# not set, the build is dev with no commit.
ARG ILUNE_VERSION=dev
ARG ILUNE_COMMIT=""
ARG ILUNE_COMMIT_DATE=""
# Set to experimental to build in the unfinished connectors, which releases leave out.
ARG GO_TAGS=""

# The stages that run commands use the builder's own processor (BUILDPLATFORM), also for an image for
# another one. Go cross-compiles, and the web UI and license files are the same everywhere. Nothing
# then runs emulated, and the final stages only copy.

# The web UI's packages, installed with the pnpm version and hash that web/package.json pins.
FROM --platform=$BUILDPLATFORM node:24.24.0-alpine3.24@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0 AS web-deps
WORKDIR /web
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable pnpm
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
# The packages in the web app, which the license file lists.
RUN pnpm licenses list --prod --json >/npm-licenses.json

FROM web-deps AS web
COPY web/ ./
RUN pnpm build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS source
WORKDIR /src
COPY go.mod go.sum ./
# The caches survive between builds on one machine and never reach the image.
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .

# Each binary is built in a separate stage from the source, so neither waits for the other and a
# target builds only what it copies. The version arguments come in only here, so a new version
# rebuilds the binaries and nothing before them.
FROM source AS build
ARG ILUNE_VERSION ILUNE_COMMIT ILUNE_COMMIT_DATE GO_TAGS
# BuildKit sets these to the platform of the image being built.
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -tags "${GO_TAGS}" -ldflags "-s -w -X main.version=${ILUNE_VERSION} \
    -X main.commit=${ILUNE_COMMIT} -X main.commitDate=${ILUNE_COMMIT_DATE}" \
    -o /ilune-server ./cmd/ilune-server

FROM source AS build-scanner
ARG ILUNE_VERSION ILUNE_COMMIT ILUNE_COMMIT_DATE GO_TAGS
# BuildKit sets these to the platform of the image being built.
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -tags "${GO_TAGS}" -ldflags "-s -w -X main.version=${ILUNE_VERSION} \
    -X main.commit=${ILUNE_COMMIT} -X main.commitDate=${ILUNE_COMMIT_DATE}" \
    -o /ilune ./cmd/ilune

# The license texts of the third-party code in both images. The build fails on a license that is
# missing or not allowed. The list of web packages names folders under /web/node_modules.
FROM source AS licenses
COPY --from=web-deps /web/node_modules /web/node_modules
COPY --from=web-deps /npm-licenses.json /npm-licenses.json
# The command runs a package in this repository, so there is no version to pin.
# hadolint ignore=DL3062
RUN --mount=type=cache,target=/go/pkg/mod \
    go -C tools run ./licenses </npm-licenses.json >/THIRD_PARTY_LICENSES.txt

# The scanner, ilune, for Compose's ilune-scanner service (target scanner).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS scanner
COPY --from=build-scanner /ilune /ilune
COPY --from=licenses /THIRD_PARTY_LICENSES.txt /THIRD_PARTY_LICENSES.txt
COPY LICENSE NOTICE /
# nonroot
USER 65532:65532
ENTRYPOINT ["/ilune"]

# The control plane, the default target.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /ilune-server /ilune-server
COPY --from=web /web/dist /web
# The web UI's folder, so that ilune-server serves it at /licenses.txt.
COPY --from=licenses /THIRD_PARTY_LICENSES.txt /web/licenses.txt
COPY LICENSE NOTICE /
ENV ILUNE_WEB_DIR=/web
# nonroot
USER 65532:65532
# The image has no shell or curl, so ilune-server checks its own readiness. The check asks
# 127.0.0.1:8080, which --listen's default and 0.0.0.0:8080 both answer. A deployment that listens
# on another port must override the check (healthcheck --address).
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/ilune-server", "healthcheck"]
ENTRYPOINT ["/ilune-server"]
