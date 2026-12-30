# Sign-in providers

Users sign in to Ilune through [Dex](https://dexidp.io/), the OpenID Connect (OIDC) service bundled
in the Compose deployment. Alongside [local accounts](../operate/accounts.md#create-local-accounts),
Administrators can register external identity providers so users sign in with corporate single
sign-on:

| Provider | Allowed accounts | Setup guide |
| --- | --- | --- |
| Microsoft Entra ID | Work accounts in one Entra ID tenant | [Microsoft Entra ID](entra.md) |
| Google Workspace | Accounts in allowlisted Workspace domains | [Google Workspace](google.md) |
| GitHub | Members of allowlisted GitHub organizations | [GitHub](github.md) |
| Okta | Users and groups assigned to the Ilune app in Okta | [Okta](okta.md) |
| Generic OpenID Connect | Accounts permitted by your OIDC provider (Keycloak, Authentik, Auth0, Ping, JumpCloud) | [OpenID Connect](oidc.md) |

## How external sign-in works

1. Register Ilune as an OAuth2 or OIDC web application in your identity provider by using Ilune's
   [redirect URI](#the-redirect-uri) to obtain a client ID (and client secret for confidential
   clients).
2. Add the provider in Ilune under **User management** > **Sign-in** (or `POST
   /api/v1/sign-in/providers`). Ilune configures Dex over mutual TLS, enabling the new sign-in
   button immediately without restarting containers.
3. Users who authenticate through the provider for the first time enter a **pending** state with
   zero access until an Administrator explicitly grants them a role (`viewer`, `operator`, or
   `administrator`). Authenticating through an external provider never grants a role automatically.

Ilune keys user records on Dex's issuer URL and the upstream provider's immutable user identifier
rather than mutable email addresses.

## After people sign in

Dex does not pre-provision accounts from external directories. Ilune records each external user on
their first sign-in:

1. Have the user sign in once: the user selects the provider button on Dex's sign-in screen,
   authenticates, and is redirected to Ilune's **Waiting for access** screen.

2. Locate the pending user: as an Administrator, open **User management** > **Users** and find the
   user under **Waiting for a role** (or list pending users via the API):

    ```sh
    curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/users |
      jq '.[] | select(.role == null and .disabled_at == null) |
        {name, issuer, subject, first_seen_at}'
    ```

    Because `subject` encodes both the upstream user ID and the provider ID in Ilune, the same
    person signing in through two different providers is displayed as two distinct records.

3. Grant a role: select `Viewer`, `Operator`, or `Administrator` next to the user and select
   **Grant** (or call `PUT /api/v1/users/role`, as shown in
   [Manage users and access](../operate/accounts.md#give-others-access)):

    ```sh
    curl -X PUT http://127.0.0.1:8080/api/v1/users/role \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      -d '{"issuer": "<issuer>", "subject": "<subject>", "role": "viewer"}'
    ```

4. Reload the browser: the user refreshes Ilune to access views permitted by their role.

## How long a sign-in lasts

With the bundled Dex, a sign-in lasts 8 hours, for local accounts and for the external providers that
you add to it. Then Ilune sends the person to sign in again. A form that is not sent by then is lost.
If you connect `ilune-server` to another OIDC issuer instead of Dex, that issuer sets the time.

Dex, the bundled sign-in service, also remembers the person in their browser. While it does, a new
tab or a new sign-in needs no password, and Dex does not ask the external provider again. It forgets
24 hours after the full sign-in, or sooner after 1 hour in which it did not sign them in. Working in
Ilune does not count, so a page left open for 8 hours usually asks for the password again.

Signing out ends what Dex remembers, but it does not cancel an ID token that was copied, such as
one in a script. The copy works until it expires.

## Take access away

To stop a person at once, select **Delete** on their row under **User management** > **Users**, or
call `DELETE /api/v1/users` with the person's `issuer` and `subject` as query parameters. This
removes their role and revokes their API tokens. For a local account you can
[disable it](../operate/accounts.md#create-local-accounts) instead. Ilune checks the role on every
request, so a copied ID token loses access too.

Changes in your identity provider do not reach Ilune at once:

- Leaving a group there does not change the person's role in Ilune (`administrator`, `operator` or
  `viewer`).
- A person who is disabled there, or unassigned from the application, cannot sign in in full any
  more. They keep their access until their current sign-in ends, which can take up to 32 hours
  while Dex still remembers them.
- Their API tokens keep working until they expire. Remove the role in Ilune to revoke them.

Removing the provider in Ilune blocks new sign-ins through it.

## The redirect URI

Every external sign-in provider redirects back to Dex's callback endpoint (`<ILUNE_DEX_URL>/dex/callback`
in Docker Compose, defaulting to `http://localhost:15556/dex/callback`, or
`https://ilune.example.com/dex/callback` behind a reverse proxy, as described in
[Configure the deployment](../operate/configure.md#change-the-address-or-ports)).

Copy the exact redirect URI from the **Add a sign-in provider** form on **User management** >
**Sign-in** or query it from the API:

```sh
curl -s -H "Authorization: Bearer $token" \
  http://127.0.0.1:8080/api/v1/sign-in/providers | jq -r .redirect_uri
```

Most identity providers reject plain `http` redirect URIs except on loopback (`127.0.0.1` or
`localhost`), and Microsoft Entra ID permits plain `http` only on `localhost`.

If you change `ILUNE_DEX_URL` after saving a provider, sign-in fails until the callback URL is
updated. Ilune displays a notice with the new redirect URI on the provider's row under
**User management** > **Sign-in** (and exposes `stale_redirect_uri` in the API). Register the new
URI in your identity provider, then select **Edit** and **Save changes** on the row in Ilune so Dex
updates its stored callback and clears the notice.

## Add, update, or remove a provider

Administrators manage providers under **User management** > **Sign-in** or through
`/api/v1/sign-in/providers`:

- Add a provider: under **Add a sign-in provider**, select the provider type, enter **Button
  text**, specify the provider's tenant, domains, organizations, or issuer URL alongside **Client
  ID** and **Client secret** (if confidential), and select **Add provider**.
- **Update settings or rotate secrets:** on the provider's row under **Sign-in methods**, select
  **Edit** to update fields or **Replace secret** to rotate the client secret without re-entering
  other settings. You cannot change a saved provider's `type`, so add a new provider instead.
- **Remove a provider:** select **Remove** on the provider's row (or `DELETE
  /api/v1/sign-in/providers/{id}`). With `DEX_API_SESSIONS_IDENTITIES_CRUD=true` enabled, Dex
  immediately invalidates active sessions opened through that provider.

| Endpoint | Effect |
| --- | --- |
| `GET /api/v1/sign-in/providers` | Lists local account status, `redirect_uri`, and all configured providers with user counts |
| `POST /api/v1/sign-in/providers` | Registers a new external sign-in provider in Dex |
| `PUT /api/v1/sign-in/providers/{id}` | Replaces all provider settings, so send every field, as `POST` does. Omitting `client_secret` keeps the existing secret unless `issuer`, `client_id`, or `tenant_id` changes |
| `DELETE /api/v1/sign-in/providers/{id}` | Removes the provider and ends its Dex sessions |

Providers statically defined in Dex's own configuration file appear with `read_only: true` and can
only be modified in that file.

## The client secret

Provider client secrets are write-only in Ilune's API: `ilune-server` forwards the secret to Dex,
never logs or returns it, and reports only `has_secret: true` on subsequent reads. Changing a
provider's `issuer`, `client_id`, or `tenant_id` requires supplying `client_secret` again so Ilune
never forwards an existing secret to a different endpoint.

!!! warning "Dex stores provider client secrets unencrypted"

    Dex persists connector configurations (including `client_secret`) unencrypted inside its
    dedicated `dex` PostgreSQL database (isolated from `ilune-server`'s database role). Protect
    disks and `pg_dump` backups of the `dex` database with the same controls as live credentials,
    and rotate provider client secrets before they expire.

## Troubleshooting

Ilune validates provider settings when you add or update a provider and returns an error naming the
rejected field. Provider-specific errors appear on each provider's setup guide, while the following
messages apply across all providers:

| Message | Cause | Fix |
| --- | --- | --- |
| `client_secret is required for this provider` | Entra ID, Google Workspace, and GitHub require a client secret, and the field is empty. | Enter the provider's client secret. |
| `client_secret must be at most 1024 printable characters without spaces` | The secret exceeds 1024 characters or contains whitespace or non-printable characters. | Paste the secret value again without surrounding spaces. |
| `client_id must be 1 to 256 printable characters without spaces` | The client ID is empty, exceeds 256 characters, or contains whitespace. | Paste the exact client ID from your identity provider. |
| `name must be 1 to 64 characters, without control characters` | The button label is empty, exceeds 64 characters, or contains control characters. | Enter a sign-in button label between 1 and 64 characters. |
| `<field> does not apply to a <type> provider` | The request includes a setting from another provider type, such as `hosted_domains` on a `github` provider. | Remove the unrelated field or select the matching provider type. |

## Direct OIDC mode (without Dex)

If you point `ILUNE_OIDC_ISSUER` directly at an external OIDC identity provider without running Dex,
Ilune authenticates tokens from that single issuer directly, `GET /api/v1/sign-in/providers` returns
`"managed": false`, and sign-in configuration is managed entirely in your identity provider.

## Required Dex environment settings

`deploy/compose.yaml` enables two Dex gRPC admin flags by default. Preserve both if running a custom
Dex deployment managed by Ilune:

| Variable | Purpose |
| --- | --- |
| `DEX_API_CONNECTORS_CRUD=true` | Allows `ilune-server` to add, update, and delete sign-in providers over mTLS |
| `DEX_API_SESSIONS_IDENTITIES_CRUD=true` | Allows `ilune-server` to revoke active sessions when removing a provider |
