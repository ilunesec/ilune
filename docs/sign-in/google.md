# Google Workspace

Configure Google Workspace single sign-on so users in your allowlisted Workspace domains can sign
in to Ilune. Personal Gmail accounts and external Google Workspace organizations are rejected.

## 1. Register Ilune in Google Cloud

1. In the [Google Cloud console](https://console.cloud.google.com), select or create a project for
   Ilune.
2. Open **Google Auth Platform** and configure the consent screen if not already set up. Under
   **Audience**, select **Internal** so Google restricts the OAuth client to your Workspace
   organization.
3. Open **Clients** > **Create client**, select **Web application**, and enter a name such as
   `Ilune`.
4. Under **Authorized redirect URIs**, add Ilune's [redirect URI](index.md#the-redirect-uri).
5. Select **Create**, then copy the **Client ID** and **Client secret** immediately.

## 2. Add the provider in Ilune

On **User management** > **Sign-in**, under **Add a sign-in provider**, select **Google Workspace**,
enter **Button text**, **Workspace domains**, **Client ID**, and **Client secret**, and select
**Add provider** (or register it via the API):

```sh
curl -X POST http://127.0.0.1:8080/api/v1/sign-in/providers \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{
        "type": "google",
        "name": "Contoso staff",
        "client_id": "<client_id>.apps.googleusercontent.com",
        "client_secret": "<client_secret>",
        "hosted_domains": ["example.com"]
      }'
```

| Field | Value |
| --- | --- |
| `name` | Sign-in button label shown in Dex (up to 64 characters) |
| `client_id` | Google OAuth client ID ending in `.apps.googleusercontent.com` |
| `client_secret` | Required Google OAuth client secret |
| `hosted_domains` | Required list of allowed Workspace domains (up to 20, such as `["example.com"]`), verified server-side against Google's `hd` ID-token claim |

## 3. Grant Ilune roles after sign-in

Authenticated users in the allowlisted Workspace domains start in a pending state with zero access
until an Administrator grants a role under **User management** > **Users** (see
[After people sign in](index.md#after-people-sign-in)).

## Rotate the client secret

1. In the Google Cloud console, add a secondary secret to the OAuth client.
2. In Ilune, select **Replace secret** on the provider's row under **User management** > **Sign-in**
   (or send all of the provider's settings, with the new secret, to
   `PUT /api/v1/sign-in/providers/<provider_id>`).
3. In the Google Cloud console, disable or delete the old secret.

## Troubleshooting

| Message | Cause | Fix |
| --- | --- | --- |
| `hosted_domains must list 1 to 20 Google Workspace domains` | The domain list is empty or exceeds 20 entries. | List between 1 and 20 Workspace domains. |
| `hosted_domains[n] is not a domain name` | Entry `n` (zero-indexed) is not a bare domain name. | Enter the domain name alone, such as `example.com`, without a URL scheme or `@` prefix. |
| `client_secret is required for this provider` | The client secret field is empty. | Enter the Google OAuth client secret. |
| `oidc: unexpected hd claim <domain>` | The user's Workspace domain is not listed in `hosted_domains`, or the user signed in with a personal account that carries no `hd` claim. | Add the Workspace domain to `hosted_domains`, or sign in with an account in a listed domain. |

Ilune returns the first three messages when you add or update a provider. The last one comes from
Dex during sign-in. Dex writes it to its log, so read it with
`docker compose -f deploy/compose.yaml logs dex`. The person signing in sees only
**Authentication failed. Please contact your administrator or try again later.**

## Limitations

- Google prompts users to confirm consent when signing in through Dex's Google connector.
- Google group membership is not evaluated because Dex requires a static Google service-account JSON
  key file on disk to read Directory API groups.
