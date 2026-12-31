# Verify a release

Every official `ilune` release archive and software bill of materials (SBOM) includes a
cryptographic build provenance attestation. Verifying the attestation confirms that Ilune's GitHub
Actions release workflow built the exact file you downloaded from the tagged commit on `main`.

!!! warning "Available starting with the first tagged release"

    Ilune has not yet published its first tagged release (`v0.1.0`). Until then, build `ilune` from
    source as shown in [Install](install.md#3-build-the-ilune-scanner). Once the repository is
    public and `v0.1.0` is published, follow the steps below to verify any release download.

## How release signing works

Each release publishes one binary archive per operating system and architecture (such as
`ilune_0.1.0_linux_amd64.tar.gz`, or `.zip` on Windows) alongside an SPDX JSON SBOM for each
archive.

During the release run on `main`, GitHub Actions generates a SLSA build provenance attestation
covering the SHA-256 digests of all archives and SBOMs and signs it keyless via
[Sigstore](https://www.sigstore.dev/) by using a short-lived OIDC certificate bound to that
workflow run. There is no long-lived signing private key to store or steal. After signing finishes,
the workflow creates the `v<version>` Git tag on that exact commit.

Always verify the archive or SBOM against the signed attestation directly. The `checksums.txt` file
attached to a release is unsigned convenience metadata, so comparing a hash against `checksums.txt`
alone does not prove build provenance.

## What you need

- For GitHub CLI verification: [GitHub CLI](https://cli.github.com/) (`gh`) **2.102.0 or later**,
  authenticated with `gh auth login`. Earlier `gh` versions matched `--signer-workflow` as a prefix
  and `--source-ref` case-insensitively (`GHSA-wjmr-j3rp-mh2g`, `GHSA-4mq3-hpgx-9cx8`).
- For standalone Sigstore verification:
  [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) alongside `gh` (or
  direct bundle download) to verify against Sigstore's public transparency log without trusting
  GitHub's verification client.
- A POSIX shell (on Windows, run the commands in Git Bash or WSL).

## Verify an archive with GitHub CLI (`gh`)

1. Set `version` to the release version without the leading `v` (for example, `0.1.0`), resolve the
   tagged commit SHA, download the archive, and verify its provenance attestation. Choose the
   `archive` value for the system that will run `ilune`:

    | System | `archive` value |
    | --- | --- |
    | Linux, x86-64 | `ilune_${version}_linux_amd64.tar.gz` |
    | Linux, ARM64 | `ilune_${version}_linux_arm64.tar.gz` |
    | macOS, Apple silicon | `ilune_${version}_darwin_arm64.tar.gz` |
    | macOS, Intel | `ilune_${version}_darwin_amd64.tar.gz` |
    | Windows, x86-64 | `ilune_${version}_windows_amd64.zip` |
    | Windows, ARM64 | `ilune_${version}_windows_arm64.zip` |

    ```sh
    version=0.1.0
    archive="ilune_${version}_linux_amd64.tar.gz" # your value from the table
    commit=$(gh api "repos/ilunesec/ilune/commits/v${version}" --jq .sha)
    gh release download "v${version}" --repo ilunesec/ilune --pattern "$archive"
    gh attestation verify "$archive" --repo ilunesec/ilune \
      --signer-workflow github.com/ilunesec/ilune/.github/workflows/release.yml \
      --source-ref refs/heads/main --source-digest "${commit:?}"
    ```

    `${commit:?}` aborts immediately if the tag lookup fails. Passing `--signer-workflow`,
    `--source-ref`, and `--source-digest` ensures that archives signed by any other workflow or
    built from any other commit are rejected.

2. Once verification succeeds, extract `ilune` and install it onto your `PATH`:

    ```sh
    tar -xzf "$archive" ilune
    mkdir -p ~/.local/bin
    install -m 0755 ilune ~/.local/bin/ilune
    ilune --version
    ```

    If your shell does not find `ilune`, add `export PATH="$HOME/.local/bin:$PATH"` to `~/.profile`
    or your shell startup file.

    On macOS, if macOS blocks `ilune`, see [Allow ilune on macOS](#allow-ilune-on-macos).

    On Windows, run `tar -xf "$archive" ilune.exe` instead of these commands, and move `ilune.exe`
    to a directory on your `PATH`.

## Verify an archive with `cosign`

With `version`, `archive`, and `commit` set and the archive downloaded in a clean directory,
download the SLSA provenance bundle and verify it directly with `cosign`:

```sh
gh attestation download "$archive" --repo ilunesec/ilune \
  --predicate-type https://slsa.dev/provenance/v1
head -n 1 sha256*.jsonl > provenance.json
cosign verify-blob-attestation "$archive" \
  --bundle provenance.json --new-bundle-format --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity \
  "https://github.com/ilunesec/ilune/.github/workflows/release.yml@refs/heads/main" \
  --certificate-github-workflow-sha "${commit:?}"
```

`cosign` prints `Verified OK` when the transparency log entry, signing workflow identity on `main`,
and tagged commit SHA all match the archive digest.

## Verify a container image

A release publishes the server as `ghcr.io/ilunesec/ilune-server` and the scanner as
`ghcr.io/ilunesec/ilune`, each for `amd64` and `arm64`. Each has the same kind of attestation as the
archives. With `version` and `commit` set as above, check an image before you run it:

```sh
gh attestation verify "oci://ghcr.io/ilunesec/ilune-server:${version}" --repo ilunesec/ilune \
  --signer-workflow github.com/ilunesec/ilune/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest "${commit:?}"
```

Check the scanner's image the same way, with `ilune` in place of `ilune-server`.

## Verify the SBOM

Each archive has a companion SPDX JSON SBOM named `<archive>.sbom.json` (generated by
[`syft`](https://github.com/anchore/syft)) listing every Go module and version compiled into the
binary. Verify the SBOM against the same provenance attestation:

```sh
sbom="${archive}.sbom.json"
gh release download "v${version}" --repo ilunesec/ilune --pattern "$sbom"
gh attestation verify "$sbom" --repo ilunesec/ilune \
  --signer-workflow github.com/ilunesec/ilune/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest "${commit:?}"
```

For automated verification inside CI/CD jobs before running a scan, see the GitHub Actions workflow
in [Scan from a pipeline](pipeline.md#3-configure-the-ci-workflow).

## Allow ilune on macOS

Ilune's macOS binaries aren't signed with an Apple Developer ID or notarized by Apple. So macOS may
block a downloaded `ilune` the first time you run it, for example after you download the archive
with a web browser. The message says that macOS can't verify the developer or check the app for
malicious software.

We haven't tried these steps on a Mac yet. If something looks different, please
[open an issue](https://github.com/ilunesec/ilune/issues/new/choose).

1. [Verify the archive](#verify-an-archive-with-github-cli-gh) that you downloaded. Don't go on if
   the check fails.
2. Run `ilune --version`, and close the warning.
3. Open **System Settings** > **Privacy & Security**, and scroll to **Security**.
4. Click **Open Anyway**. The button is there for about an hour after you try to run `ilune`.
5. If macOS asks you to confirm, confirm that you want to open `ilune`. If it asks for your login
   password, enter it.
6. Run `ilune --version` again.

This makes an exception for `ilune` only. Leave Gatekeeper and the other security settings as they
are. If macOS says that `ilune` will damage your computer or is damaged, don't open it.

Apple describes these steps in
[Open an app by overriding security settings](https://support.apple.com/guide/mac-help/open-an-app-by-overriding-security-settings-mh40617/mac)
and [Safely open apps on your Mac](https://support.apple.com/en-us/102445).
