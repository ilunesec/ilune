# Governance

Ilune is a single-maintainer open source project. This document explains how project decisions and
releases are managed and what happens if maintenance stops.

## Maintainer responsibilities

The maintainer reviews and merges pull requests, sets project scope and architectural direction,
and publishes releases. Community members are encouraged to propose features, connectors, and fixes
through issues and pull requests, with final merge and design decisions resting with the
maintainer.

## Architectural decisions

Changes to public or core contracts (such as the NDJSON record schema in `record/`, the connector
SDK in `sdk/`, the HTTP API in `api/openapi.yaml`, or adding new external dependencies) record
their context, decision, and trade-offs directly in the proposing issue or pull request before or
alongside the code change. Superseding decisions reference the earlier decision they replace.

## Releases

Releases follow Semantic Versioning. During `v0.x` pre-release development, minor versions can
introduce breaking schema or API changes documented in release notes. All official releases are
built and attested from `main` as described in [CONTRIBUTING.md](CONTRIBUTING.md#releasing).

## Project continuity

Because Ilune has one maintainer, active development pauses if the maintainer steps away. In that
event, the maintainer will post a notice in `README.md`, archive the repository in read-only mode
so source code and commit history remain available, and link to active community forks. Under the
[Apache-2.0 license](LICENSE), anyone can fork and continue developing Ilune. Repository ownership
is never transferred automatically.

## Amendments

Updates to this governance document are made via pull request on `main`.
