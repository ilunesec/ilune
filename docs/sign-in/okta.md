# Okta

Configure Okta single sign-on so users and groups assigned to Ilune's application in Okta can sign
in via OpenID Connect. Selecting **Okta** in Ilune's **Add a sign-in provider** form saves the
provider with the `oidc` connector type.

## 1. Register Ilune in Okta

1. In the Okta Admin Console, open **Applications** > **Applications** > **Create App
   Integration**.
2. Select **OIDC - OpenID Connect** as the sign-in method and **Web Application** as the
   application type.
3. Enter an application name (such as `Ilune`) and keep **Authorization Code** under **Grant type**.
4. Under **Sign-in redirect URIs**, paste Ilune's [redirect URI](index.md#the-redirect-uri), and
   remove any suggested sign-out redirect URI.
5. Under **Assignments**, restrict access to the Okta groups allowed to use Ilune (**Limit access to
   selected groups**).
6. Select **Save**, then copy the **Client ID** and **Client secret**.

Determine your Okta issuer URL: either your org URL (such as `https://contoso.okta.com`) or, if
using a custom Okta authorization server, its **Issuer URI** shown under **Security** > **API** >
**Authorization Servers** (such as `https://contoso.okta.com/oauth2/default`).

## 2. Add the provider in Ilune

On **User management** > **Sign-in**, under **Add a sign-in provider**, select **Okta**, enter
**Button text**, **Issuer URL**, **Client ID**, and **Client secret**, and select **Add provider**
(or register it via the API with `"type": "oidc"`):

```sh
curl -X POST http://127.0.0.1:8080/api/v1/sign-in/providers \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{
        "type": "oidc",
        "name": "Okta",
        "issuer": "https://contoso.okta.com",
        "client_id": "<client_id>",
        "client_secret": "<client_secret>"
      }'
```

| Field | Value |
| --- | --- |
| `name` | Sign-in button label shown in Dex (up to 64 characters) |
| `issuer` | Okta domain or custom authorization server issuer URL (`https://...`) |
| `client_id` | Okta application client ID |
| `client_secret` | Okta application client secret |

## 3. Grant Ilune roles after sign-in

Only users assigned to the app integration in Okta can authenticate, and first-time users wait in a
pending state until an Administrator grants an Ilune role under **User management** > **Users** (see
[After people sign in](index.md#after-people-sign-in)).

## Rotate the client secret

1. In Okta, generate a second secret under **Client Credentials** on the application.
2. In Ilune, select **Replace secret** on the provider's row under **User management** > **Sign-in**
   (or send all of the provider's settings, with the new secret, to
   `PUT /api/v1/sign-in/providers/<provider_id>`). Public clients without a secret use **Edit** to
   add one.
3. In Okta, deactivate the older secret after confirming sign-in succeeds.

## Troubleshooting

| Message | Cause | Fix |
| --- | --- | --- |
| `issuer must be the provider's https issuer URL, without a query or fragment` | The issuer URL does not start with `https://`, or it includes a query string or fragment. | Enter your Okta domain or authorization server issuer URI, such as `https://contoso.okta.com`. |
| `client_secret must be at most 1024 printable characters without spaces` | The secret exceeds 1024 characters or contains whitespace or non-printable characters. | Paste the secret value again without surrounding spaces. |
| `missing "email_verified" claim` | Okta's ID token omitted the `email_verified` claim, causing Dex to refuse the sign-in. | Confirm the Okta application returns both `email` and `email_verified` claims. |

Ilune returns the first two messages when you add or update a provider. The last one comes from
Dex during sign-in. Dex writes it to its log, so read it with
`docker compose -f deploy/compose.yaml logs dex`. The person signing in sees only
**Authentication failed. Please contact your administrator or try again later.**

## Limitations

- Dex uses both Proof Key for Code Exchange (PKCE) and the client secret when exchanging
  authorization codes with Okta.
- For public-client PKCE setups without a secret, see
  [OpenID Connect](oidc.md#without-a-client-secret). Confidential **Web Application** mode is the
  recommended and tested configuration.
