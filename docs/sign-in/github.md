# GitHub

Configure GitHub single sign-on so members of allowlisted GitHub.com organizations can sign in to
Ilune. Accounts outside your listed organizations are rejected.

## 1. Register an OAuth App in GitHub

Register the OAuth App under your GitHub organization rather than a personal user account so no
single person's account owns it (if a personal account already owns the app, transfer its ownership
to the organization in GitHub). Dex's GitHub connector requires an **OAuth App** rather than a
GitHub App:

1. In GitHub, open your organization's **Settings** > **Developer settings** > **OAuth Apps** >
   **New OAuth App**.
2. Enter an application name (such as `Ilune`) and your `ILUNE_WEB_URL` as the **Homepage URL**.
3. Paste Ilune's [redirect URI](index.md#the-redirect-uri) into **Authorization callback URL**.
4. Select **Register application**, copy the **Client ID**, select **Generate a new client
   secret**, and copy the secret value immediately.

If your GitHub organization enforces third-party OAuth App restrictions, approve the newly created
app under organization **Settings** > **Third-party Access** > **OAuth app policy** (**Review** >
**Grant access**) so Dex can verify organization membership during sign-in.

## 2. Add the provider in Ilune

On **User management** > **Sign-in**, under **Add a sign-in provider**, select **GitHub**, enter
**Button text**, **Organizations**, **Client ID**, and **Client secret**, and select
**Add provider** (or register it via the API):

```sh
curl -X POST http://127.0.0.1:8080/api/v1/sign-in/providers \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{
        "type": "github",
        "name": "GitHub",
        "client_id": "<client_id>",
        "client_secret": "<client_secret>",
        "orgs": ["contoso"]
      }'
```

| Field | Value |
| --- | --- |
| `name` | Sign-in button label shown in Dex (up to 64 characters) |
| `client_id` | GitHub OAuth App client ID |
| `client_secret` | Required GitHub OAuth App client secret |
| `orgs` | Required list of GitHub organization login names (up to 20) whose members can sign in |

Dex requests the `user:email` and `read:org` scopes and keys user identities on GitHub's immutable
numeric user ID so account renames preserve role assignments.

## 3. Grant Ilune roles after sign-in

Organization members who sign in start in a pending state until an Administrator grants a role
under **User management** > **Users** (see [After people sign in](index.md#after-people-sign-in)).

## Rotate the client secret

You can replace the client secret at any time:

1. In GitHub, select **Generate a new client secret** on the OAuth App.
2. In Ilune, select **Replace secret** on the provider's row under **User management** > **Sign-in**
   (or send all of the provider's settings, with the new secret, to
   `PUT /api/v1/sign-in/providers/<provider_id>`).
3. In GitHub, delete the old secret after confirming sign-in succeeds.

## Troubleshooting

| Message | Cause | Fix |
| --- | --- | --- |
| `orgs must list 1 to 20 GitHub organizations` | The organization list is empty or exceeds 20 entries. | List between 1 and 20 GitHub organizations. |
| `orgs[n] is not a GitHub organization name` | Entry `n` (zero-indexed) is not a valid GitHub organization login. | Enter the login handle from the organization URL, such as `contoso` from `github.com/contoso`. |
| `client_secret is required for this provider` | The client secret field is empty. | Enter the GitHub OAuth App client secret. |
| `github: user "<login>" not in required orgs or teams` | The account does not belong to any listed organization, or an organization restricting third-party OAuth Apps has not approved Ilune. | Add the organization to `orgs`, or approve Ilune under **Settings** > **Third-party Access** > **OAuth app policy** in GitHub. |
| `github: user has no verified, primary email or preferred-domain email` | The GitHub account has no public email address and no verified primary email address. | Verify a primary email address in the user's GitHub email settings. |

Ilune returns the first three messages when you add or update a provider. The last two come from
Dex during sign-in. Dex writes them to its log, so read them with
`docker compose -f deploy/compose.yaml logs dex`. The person signing in sees only
**Authentication failed. Please contact your administrator or try again later.**

## Limitations

- The `github` sign-in provider authenticates against `github.com` only. GitHub Enterprise Server
  is not supported for user sign-in.
- A user whose GitHub account has no public email address must have a verified primary email
  address, or Dex refuses the sign-in.
