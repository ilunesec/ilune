# OpenID Connect

Any standards-compliant OpenID Connect (OIDC) identity provider, such as Keycloak, Authentik, Auth0,
Ping Identity, or JumpCloud, can authenticate users into Ilune. For Okta-specific steps, see
[Okta](okta.md).

## Provider requirements

Your identity provider must support three standard OIDC capabilities:

- HTTPS OIDC discovery at `<issuer>/.well-known/openid-configuration`
- `email` and `email_verified: true` claims in issued ID tokens (Dex rejects sign-ins lacking a
  verified email claim)
- OAuth 2.0 Authorization Code flow with Ilune's [redirect URI](index.md#the-redirect-uri)
  registered on the client

Dex requests the `openid`, `profile`, and `email` scopes and enables Proof Key for Code Exchange
(PKCE) automatically whenever advertised by the provider's discovery document.

## 1. Register Ilune with your OIDC provider

Create an OIDC confidential web client (or server-compatible PKCE public client) configured for the
Authorization Code flow with Ilune's [redirect URI](index.md#the-redirect-uri). Record the client
ID, client secret (if confidential), and exact `https://` issuer URL.

## 2. Add the provider in Ilune

On **User management** > **Sign-in**, under **Add a sign-in provider**, select **Other OpenID
Connect provider**, enter **Button text**, **Issuer URL**, **Client ID**, and **Client secret**,
and select **Add provider** (or register it via the API):

```sh
curl -X POST http://127.0.0.1:8080/api/v1/sign-in/providers \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{
        "type": "oidc",
        "name": "Contoso staff",
        "issuer": "https://id.example.com/realms/staff",
        "client_id": "<client_id>",
        "client_secret": "<client_secret>"
      }'
```

| Field | Value |
| --- | --- |
| `name` | Sign-in button label shown in Dex (up to 64 characters) |
| `issuer` | Required `https://` OIDC issuer URL (with no query string) |
| `client_id` | Registered OIDC client ID |
| `client_secret` | Client secret for confidential clients (omit only for PKCE public clients) |

## Without a client secret

If your provider registers Ilune as a **public client** requiring PKCE without a client secret,
leave **Client secret** blank in the web UI (or omit `client_secret` in the JSON payload). The
provider must accept server-side token exchanges without browser `Origin` headers (note that
Microsoft Entra ID rejects server-side public-client Web exchanges, so use the dedicated
[Microsoft Entra ID](entra.md) provider with a client secret instead).

## Restrict access and grant roles

Restrict application assignments to authorized groups inside your OIDC provider so unauthorized
accounts cannot authenticate. First-time users wait in a pending state until an Administrator
grants a role under **User management** > **Users** (see
[After people sign in](index.md#after-people-sign-in)).

## Troubleshooting

| Message | Cause | Fix |
| --- | --- | --- |
| `issuer must be the provider's https issuer URL, without a query or fragment` | The issuer URL does not start with `https://`, or it includes a query string or fragment. | Enter the exact `issuer` URL advertised in the provider's discovery document. |
| `client_secret must be at most 1024 printable characters without spaces` | The secret exceeds 1024 characters or contains whitespace or non-printable characters. | Paste the secret value again without surrounding spaces. |
| `missing "email_verified" claim` | The provider's ID token omitted `email_verified`, causing Dex to refuse the sign-in. | Configure the OIDC client to emit `email_verified` in ID tokens. |
| `missing email claim, not found "email" key` | The provider's ID token omitted the `email` claim. | Configure the OIDC client to include the `email` claim in ID tokens. |

Ilune returns the first two messages when you add or update a provider. The last two come from
Dex during sign-in. Dex writes them to its log, so read them with
`docker compose -f deploy/compose.yaml logs dex`. The person signing in sees only
**Authentication failed. Please contact your administrator or try again later.**

## Limitations

- Advanced Dex OIDC connector options (such as custom private CA bundles or non-standard claim
  mappings) must be configured directly in Dex's static configuration file, where Ilune lists the
  provider as `read_only: true`.
- Because Dex fetches `<issuer>/.well-known/openid-configuration` from inside your container
  network when an Administrator registers an OIDC provider, restrict the `administrator` role to
  trusted operators.
