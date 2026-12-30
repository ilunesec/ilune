# Manage users and access

Ilune controls access with three built-in roles (`viewer`, `operator`, and `administrator`),
authenticates users through OpenID Connect [sign-in providers](../sign-in/index.md) or local Dex
accounts, and issues scoped tokens for API scripts and scanners.

## Give others access

Every authenticated user and role-scoped API token holds one of three roles:

- **Viewer** (`viewer`): read-only access to the dashboard, identities, access graphs, findings,
  scan history, health status, and CSV reports.
- **Operator** (`operator`): all Viewer permissions, plus managing sources, scanners, and scan
  schedules, requesting on-demand scans, uploading scan streams, overriding deletion thresholds,
  and assigning manual owners.
- **Administrator** (`administrator`): all Operator permissions, plus managing users, roles, local
  accounts, sign-in providers, all API tokens, source purging, and reading the audit log.

First-time users who sign in through an external provider (or a newly created CLI account) remain
in a **pending** state with no access until an Administrator grants a role:

=== "Web interface"

    1. Open **User management** > **Users**.
    2. Under **Waiting for a role**, choose a role next to the pending user and select **Grant**.

=== "API (`curl`)"

    List users to find the pending user's `issuer` and `subject`, then assign `<role>` (`viewer`,
    `operator`, or `administrator`):

    ```sh
    curl -s http://127.0.0.1:8080/api/v1/users -H "Authorization: Bearer $token"
    curl -X PUT http://127.0.0.1:8080/api/v1/users/role \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      -d '{"issuer": "<issuer>", "subject": "<subject>", "role": "<role>"}'
    ```

### Issue role-scoped API tokens

Operators and Administrators can create API tokens for scripts and automation (Viewers cannot
create API tokens):

1. Open the account menu and select **Your settings**.
2. Under **Create an API token**, enter a **Name**, select a **Role** up to your own role (choose
   **Viewer** for read-only reporting scripts), pick an expiration date (up to 90 days), and select
   **Create token**.
3. Copy the token immediately. Ilune displays it once and stores only its hash.

**Your settings** lists the tokens that you created, and every role can revoke its own there.
Administrators see and revoke everyone's tokens under **User management** > **Tokens**.

API tokens cannot create other API tokens, register scanners, rotate scanner tokens, or modify your
own account profile. Lowering or revoking a user's role automatically revokes any API tokens they
created with a higher role. For CI/CD scan uploads, register a source-scoped scanner token under
**Scanner & Sources** > **Scanners** instead (see [Scan from a pipeline](../get-started/pipeline.md)).

## Create local accounts

When users do not sign in through an external [sign-in provider](../sign-in/index.md),
Administrators can create local accounts stored in Dex:

=== "Web interface"

    1. Open **User management** > **Users**.
    2. Under **Create a local account**, enter the person's **Name** and **Email**, select a
       **Role**, and select **Create account**.
    3. Copy the generated password shown once on screen and share it with the user over a secure
       channel.

=== "API (`curl`)"

    ```sh
    curl -X POST http://127.0.0.1:8080/api/v1/users \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      -d '{"email": "carol@example.com", "username": "carol", "role": "viewer"}'
    ```

    The JSON response returns the one-time `password` along with the account's `issuer` and
    `subject` identifiers.

Administrators can manage existing local accounts from **User management** > **Users** or via the
API:

| Endpoint | Effect |
| --- | --- |
| `POST /api/v1/users/password?issuer=...&subject=...` | Generates a new one-time password, ends sign-in sessions, and [refuses open pages](#after-a-stolen-device) from their next request |
| `POST /api/v1/users/mfa-reset?issuer=...&subject=...` | Clears a lost TOTP authenticator device so the user enrolls a new one at next sign-in. Sessions and open pages stay signed in |
| `POST /api/v1/users/disable?issuer=...&subject=...` | Removes the user's Ilune role, revokes their API tokens, and locks their password |
| `DELETE /api/v1/users?issuer=...&subject=...` | Deletes the user from Ilune and removes the local account from Dex |

!!! note "Disabling versus deleting local accounts"

    Dex's gRPC admin API does not support a native disabled flag. Disabling a local account removes
    its Ilune role and sets a locked password hash, which a subsequent password reset would clear.
    Delete local accounts that should never sign in again.

A sign-in lasts 8 hours. Disabling or deleting an account, or removing its role, takes effect on
the next request. See [How long a sign-in lasts](../sign-in/index.md#how-long-a-sign-in-lasts).

### Self-service account management

Users signed in to the web interface with a local account (not via an API token) can update their
display name, change their password, or reset their authenticator from **Your settings**
(`/settings`) in the account menu or via `/api/v1/me`:

| Endpoint | Effect |
| --- | --- |
| `PATCH /api/v1/me` (`{"name": "..."}`) | Updates the user's display name (up to 100 bytes) |
| `POST /api/v1/me/password` (`{"current_password": "...", "new_password": "..."}`) | Verifies the current password, sets a new password (15 characters to 72 bytes), ends sign-in sessions, and [refuses every open page](#after-a-stolen-device), yours included |
| `POST /api/v1/me/mfa-reset` (`{"current_password": "..."}`) | Verifies the current password and clears the enrolled TOTP device. Sessions and open pages stay signed in |

After five failed current-password checks within 15 minutes across password and MFA endpoints, Ilune
returns HTTP `429` with a `Retry-After` header until the 15-minute window expires.

### Configure mutual TLS between `ilune-server` and Dex

`ilune-server` manages local accounts and sign-in providers over Dex's internal gRPC admin API by
using mutual TLS certificates stored in the `dex-certs` Docker volume. The `ilune-server dex-certs`
init job generates a two-year certificate set on first startup (discarding the ephemeral CA private
key immediately after signing) and automatically rotates the set during `docker compose up`
whenever certificates are within 30 days of expiration, incomplete, or mismatched. Neither
`ilune-server` nor Dex requires a manual restart after rotation because both reload certificate
files automatically.

!!! warning "Supplying custom PKI certificates for Dex"

    To use your own PKI instead of auto-generated certificates, place `ca.crt`, `dex.crt` (valid
    for hostname `dex`), `dex.key`, `ilune.crt`, and `ilune.key` into the `dex-certs` volume before
    first startup, without the CA private key. Use a dedicated CA scoped exclusively to this link,
    because Dex trusts any client certificate signed by `ca.crt` to manage all accounts.

## Require a one-time code

To require every local Dex account to authenticate with a time-based one-time password (TOTP) from
an authenticator app, set `ILUNE_REQUIRE_TOTP=true` in `deploy/.env` and re-create `dex` and
`ilune-server`:

```sh
printf '\nILUNE_REQUIRE_TOTP=true\n' >> deploy/.env
docker compose -f deploy/compose.yaml up -d dex ilune-server
```

`ilune-server` accepts only `true` or `false` (or unset) for `ILUNE_REQUIRE_TOTP` and exits on any
other value. Keep the setting identical on both `dex` and `ilune-server` if deploying outside
Compose.

On their next sign-in, each local user scans a QR code to enroll an authenticator app. While
`ILUNE_REQUIRE_TOTP=true`, Dex's OAuth2 [`password` grant](#allow-the-password-grant) stays off.
For `curl` commands, sign in through the web interface and create an API token under
**Your settings**:

```sh
printf 'API token: '; stty -echo; read -r token; stty echo; echo
```

## Allow the password grant

Dex's OAuth2 `password` grant lets a script get a token with a local account's email and password,
without a browser. It is off by default. For scripts that call the API, use an API token instead.

To turn the grant on, set `ILUNE_ALLOW_PASSWORD_GRANT=true` in `deploy/.env` and create `dex` again
with `docker compose -f deploy/compose.yaml up -d dex`. The grant never asks for a one-time code,
so it stays off while `ILUNE_REQUIRE_TOTP=true`. Dex does not start if
`ILUNE_ALLOW_PASSWORD_GRANT` is set to anything other than `true` or `false`.

Leaving the grant off does not protect local accounts from password guessing, because the sign-in
page accepts passwords too.

## Reset a password or lost authenticator

These recovery steps apply to local Dex accounts. Users who sign in through an external
[sign-in provider](../sign-in/index.md) reset passwords and MFA factors in that identity provider.

- **Reset a local password:** On **User management** > **Users**, select **Reset password** next to
  the user (or call `POST /api/v1/users/password` with `issuer` and `subject` query parameters).
  Share the one-time generated password securely so the user can sign in and set a new password
  under **Your settings**. The reset ends the user's sign-in sessions, and their open pages must
  sign in again.
- **Reset a lost authenticator device:** On **User management** > **Users**, select
  **Reset authenticator** next to the user (or call `POST /api/v1/users/mfa-reset` with `issuer`
  and `subject`, which returns HTTP `204`). The user enrolls a new authenticator device on their
  next sign-in. The reset does not sign the user out anywhere.

### After a stolen device

A password reset or change makes Ilune refuse every sign-in of that person from before it. A page
that is open on the stolen device goes to the sign-in page on its next request. What it already
shows stays on screen.

1. On **User management** > **Users**, select **Reset password** next to the user (or call
   `POST /api/v1/users/password`). Copy the new password, and don't hand it over yet. Until step 2,
   the codes on the old device still count. If the account was disabled, first give the role back
   under **Waiting for a role**, because step 2 needs it.
2. Select **Reset authenticator** next to the user (or call `POST /api/v1/users/mfa-reset`).
3. Give the user the new password.
4. On **User management** > **Tokens**, look for API tokens and scanner tokens that the user
   created, and select **Revoke** on any that you don't recognize. A password reset leaves tokens
   working, and somebody at the open page could have created one.

You cannot reset your own password there, so ask another Administrator. If you are the only one,
change your password under **Your settings**, sign in again, reset your authenticator there, and
check your tokens.

## Regain the Administrator role

Ilune prevents removing, demoting, or disabling the last active Administrator. If you are locked out
of all Administrator sessions, recover access by using the first available method:

1. Ask another Administrator to reset your local password or authenticator, or grant the
   `administrator` role to another account you control.
2. Use an unexpired `administrator`-scoped API token to reset credentials or grant a role via
   `/api/v1/users/password` or `/api/v1/users/role`. (Tokens created with lower roles or scanner
   tokens cannot grant Administrator access, and `ilune-server bootstrap-token` is disabled once an
   Administrator exists.)
3. Run `ilune-server recover-admin` from a shell on the control plane host.

### Recover from the control plane's container

`ilune-server recover-admin` promotes an existing Ilune user matching `--email` to `administrator`:

```sh
docker compose -f deploy/compose.yaml exec ilune-server /ilune-server recover-admin \
  --email you@example.com
```

- For a local account, the command resets the password, clears any enrolled TOTP device, terminates
  Dex sessions, grants `administrator`, and prints the new one-time password to standard output.
  Sign in immediately, enroll a new TOTP device if required, and change your password.
- For an external OIDC account, the command grants `administrator` without modifying external
  credentials, matching only email addresses that the provider marked verified at the user's last
  sign-in.

Ilune records a user only after their first sign-in. If your external identity provider is
unavailable and you have no existing local account, create a fresh local account with a distinct
email address, sign in once so Ilune records the user on **Waiting for access**, and then run
`recover-admin`:

```sh
docker compose -f deploy/compose.yaml exec ilune-server /ilune-server create-account \
  --email you+recovery@example.com --username you
```

`recover-admin` refuses email addresses that match zero users or multiple users (such as a local
account and an SSO account sharing one email address).

!!! warning "Host access equivalence"

    Anyone with `docker exec` or container-host access to `ilune-server` can grant themselves
    `administrator` using `recover-admin`. Restrict host access accordingly. Change the printed
    password immediately after signing in so it does not remain usable from terminal scrollback,
    and review the resulting `system:cli:recover-admin` entries (`user.administrator_recovered`) in
    the audit log.
