# Install

An Ilune deployment consists of two components built from this repository:

- The **control plane** (`ilune-server`), which stores the inventory in PostgreSQL, evaluates
  security checks, schedules scan requests, and serves the web interface and HTTP API.
- The **scanner** (`ilune`), a CLI binary that connects to your identity sources with read-only
  credentials and uploads metadata record streams to the control plane.

The control plane never connects to target sources or holds source credentials.

!!! warning "Pre-release (`v0`)"

    Ilune does not yet publish prebuilt release binaries or container images. The steps on this page
    build Ilune from source and bind all container ports to `127.0.0.1` on your local machine.

## What you need

- [Docker](https://docs.docker.com/get-docker/) with Docker Compose
- OpenSSL, to generate database passwords
- [Go](https://go.dev/dl/) (the version specified in `go.mod`), to build the `ilune` CLI
- [Git](https://git-scm.com/)

The Compose stack runs PostgreSQL 18. If you connect `ilune-server` to an external PostgreSQL
instance, it must run PostgreSQL 17 or later; the server verifies the database version at
startup. See [Use an external PostgreSQL](../operate/configure.md#use-an-external-postgresql).

## 1. Start the control plane

1. Clone the repository and enter the working directory:

    ```sh
    git clone https://github.com/ilunesec/ilune.git
    cd ilune
    ```

2. Generate random passwords for PostgreSQL, Ilune, and the bundled [Dex](https://dexidp.io/) OpenID
   Connect provider in `deploy/.env`:

    ```sh
    openssl version && (umask 077; set -C
      for v in POSTGRES_PASSWORD ILUNE_DB_PASSWORD DEX_DB_PASSWORD; do
        echo "$v=$(openssl rand -hex 24)"; done > deploy/.env)
    ```

    `deploy/.env` is ignored by Git and holds the only copy of your database passwords. `set -C`
    prevents overwriting an existing `deploy/.env` file, because PostgreSQL retains the passwords
    set when its volume was initialized. To customize ports, external URLs, or PostgreSQL memory
    before starting the stack, see [Configure the deployment](../operate/configure.md). If you are
    updating an existing checkout, see [Upgrade](../operate/upgrade.md).

3. Export build version metadata from Git and start the Compose stack:

    ```sh
    export ILUNE_VERSION="$(git describe --tags --always --dirty)" \
      ILUNE_COMMIT="$(git rev-parse HEAD)" ILUNE_COMMIT_DATE="$(TZ=UTC git log -1 --format=%cd \
      --date=format-local:%Y-%m-%dT%H:%M:%SZ)"
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      up -d --build --remove-orphans --wait
    ```

    There is no release yet, so there are no images to download. `deploy/compose.build.yaml` builds
    them from your checkout. The other commands in these guides use the images you built.

    From the first release, you download the images instead, after you
    [check them](verify.md#verify-a-container-image):
    `docker compose -f deploy/compose.yaml up -d --remove-orphans --wait`.

    `--wait` returns once PostgreSQL, Dex, and `ilune-server` pass their health checks. All services
    run as non-root users on read-only root filesystems with CPU and memory limits.

4. Verify that the control plane is ready and serving `http://localhost:8080`:

    ```sh
    curl http://127.0.0.1:8080/readyz
    ```

    The command prints `ready`. Open the web interface in your browser at `http://localhost:8080`
    (not `http://127.0.0.1:8080`, because Dex restricts browser origins to `ILUNE_WEB_URL`).

## 2. Become the administrator

Dex starts with no user accounts. Bootstrap your first Administrator account from the control plane
container:

1. Create your local account, replacing `you@example.com` and `you` with your email address and
   username:

    ```sh
    docker compose -f deploy/compose.yaml exec ilune-server /ilune-server create-account \
      --email you@example.com --username you
    ```

    Save the generated password printed to your terminal in a password manager immediately. Dex
    stores only a password hash, and the new account starts with no role.

2. Issue a one-time bootstrap token:

    ```sh
    docker compose -f deploy/compose.yaml exec ilune-server /ilune-server bootstrap-token
    ```

    `ilune-server` prints the token once to your terminal and stores only its hash. Claim the token
    immediately; restarting the server or running the command again invalidates the previous token,
    and the command is disabled permanently once an Administrator exists.

3. Open `http://localhost:8080` in your browser, sign in with your email and generated password,
   and paste the bootstrap token on the **Waiting for access** screen to claim the `administrator`
   role. After five wrong tokens, Ilune refuses your claims for up to 15 minutes.

??? note "Claim the role without a browser"

    You can sign in with Dex's password grant and claim `<bootstrap_token>` (the value printed in
    step 2) with `curl`. The grant is off by default, and stays off while one-time codes are
    required (`ILUNE_REQUIRE_TOTP=true`). Turn it on and create `dex` again:

    ```sh
    printf '\nILUNE_ALLOW_PASSWORD_GRANT=true\n' >> deploy/.env
    docker compose -f deploy/compose.yaml up -d --wait dex
    ```

    Then sign in and claim the role:

    ```sh
    printf 'Email: '; read -r email; printf 'Password: '; stty -echo; read -r password; stty echo
    echo
    token=$(printf '%s' "$password" | curl -s http://127.0.0.1:15556/dex/token \
      -d grant_type=password -d client_id=ilune-web -d 'scope=openid email profile' \
      --data-urlencode "username=$email" --data-urlencode password@- | jq -r .id_token)
    curl -X POST http://127.0.0.1:8080/api/v1/bootstrap/claim \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      -d '{"token": "<bootstrap_token>"}'
    ```

    Afterwards, turn the grant off: remove the `ILUNE_ALLOW_PASSWORD_GRANT` line from `deploy/.env`
    and run `docker compose -f deploy/compose.yaml up -d dex`. The grant being off does not protect
    the sign-in page from password guessing.

To configure OpenID Connect single sign-on, grant roles to teammates, enable TOTP multifactor
authentication, or create API tokens, see [Sign-in providers](../sign-in/index.md) and
[Manage users and access](../operate/accounts.md).

## 3. Build the `ilune` scanner

Build the `ilune` CLI binary and place it in a directory on your `PATH`, such as `~/.local/bin`:

```sh
go build -ldflags "-X main.version=$(git describe --tags --always --dirty) \
  -X main.commit=$(git rev-parse HEAD)" -o ~/.local/bin/ilune ./cmd/ilune
ilune --version
```

Once official releases are published, you can download and verify signed release archives instead
(see [Verify a release](verify.md)). The macOS binaries aren't signed by Apple, so macOS may block
a downloaded `ilune`; see [Allow ilune on macOS](verify.md#allow-ilune-on-macos).

## 4. Run a scanner beside the control plane

For one-off scans or [CI/CD pipeline scans](pipeline.md), the `ilune` CLI binary from Step 3 is all
you need, and you can continue directly to [Your first scan](first-scan.md).

To run scheduled 24-hour scans or trigger on-demand scans from the web interface, start the
persistent `ilune-scanner` service (`ilune run`) in Docker Compose. The
`deploy/scanner/start.sh` script sets it up on Linux and macOS. Run it as your own user, not with
`sudo`.

A scanner beside the control plane keeps the source's credential on the Ilune server. To keep it
off that server, run `ilune run` on another server, or [scan from a pipeline](pipeline.md). Someone
who gets into the Ilune server then does not get the credential. Such a scanner needs an address of
Ilune that it can reach, over HTTPS. See
[Run behind a reverse proxy](../operate/configure.md#run-behind-a-reverse-proxy).

1. In the web interface, open **Scanner & Sources** > **Scanners**, select **Add a scanner**, enter
   a name (such as `compose`), select any sources you have already created, and select
   **Create scanner and token**. Keep the token at hand, because it is shown only once.

2. Copy `deploy/scanner/ilune.example.yaml` to `deploy/scanner/ilune.yaml` and add a source entry
   for each target system, following its guide in [Connect a source](../connect/index.md). Name the
   variable that holds each secret in `secret_env`, and give each certificate or key file as
   `/etc/ilune/secrets/<file>`, where `<file>` is its file name.

3. Start the scanner:

    ```sh
    ./deploy/scanner/start.sh
    ```

    The script asks for the scanner token, each secret, and the location of each certificate or key
    file. What you type for a token or secret stays hidden. The script saves the answers in
    `deploy/scanner/`, readable only by you, checks `ilune.yaml` with `ilune validate`, and starts
    the container. If your user ID is not `1000`, it also adds `ILUNE_SCANNER_USER` to
    `deploy/.env`.

    To use an `ilune.yaml` from another folder, give its path, such as
    `./deploy/scanner/start.sh ~/Downloads/ilune.yaml`. The script asks before it replaces a
    different `deploy/scanner/ilune.yaml`.

4. Inspect the logs. The scanner checks in with `http://ilune-server:8080` over the internal
   Compose network every 30 seconds:

    ```sh
    docker compose -f deploy/compose.yaml logs -f ilune-scanner
    ```

After you add a source to `deploy/scanner/ilune.yaml`, run `./deploy/scanner/start.sh` again. It
asks only for what is missing, then restarts the scanner. To enter a secret again, run
`./deploy/scanner/start.sh --replace <name>`, where `<name>` is the variable in `secret_env`.

??? note "Set up the scanner by hand"

    1. Save the scanner token in `deploy/scanner/token`:

        ```sh
        mkdir -p deploy/scanner/secrets
        printf 'Scanner token: '; stty -echo; read -r scanner_token; stty echo; echo
        (umask 077; printf '%s\n' "$scanner_token" > deploy/scanner/token)
        ```

    2. Put certificate and key files in `deploy/scanner/secrets/`, and each secret in
       `deploy/scanner/scanner.env` as a `NAME='value'` line. Keep these files readable only by
       you.

    3. The container runs as UID `1000`. If `id -u` prints a different number, add
       `ILUNE_SCANNER_USER=<uid>:<gid>` (your numeric user and group IDs) to `deploy/.env`.

    4. Start the container. Run the same command after you change any of these files:

        ```sh
        docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
          --profile scanner up -d --force-recreate ilune-scanner
        ```

## Next steps

- [Your first scan](first-scan.md): connect a source, upload your first scan, and explore findings
  in the web interface.
- [Connect a source](../connect/index.md): view read-only permission tables and setup commands per
  integration.
- [Configure the deployment](../operate/configure.md): change ports, set up HTTPS behind a reverse
  proxy, or size PostgreSQL for large inventories.
- [Manage users and access](../operate/accounts.md): grant `viewer`, `operator`, or `administrator`
  roles and require authenticator one-time codes.
