# Microsoft Entra ID

Configure Microsoft Entra ID single sign-on so users in a single Entra directory tenant can sign in
to Ilune with their work accounts. Accounts from external tenants and personal Microsoft accounts
are rejected.

## 1. Register Ilune in Microsoft Entra ID

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** >
   **App registrations** > **New registration**.
2. Enter an application name, such as `Ilune`.
3. Under **Supported account types**, select **Accounts in this organizational directory only**.
4. Under **Redirect URI**, select the **Web** platform (not **Single-page application**, because Dex
   exchanges authorization codes server-side) and paste Ilune's
   [redirect URI](index.md#the-redirect-uri).
5. Select **Register**, then copy the **Application (client) ID** and **Directory (tenant) ID**
   from the application's **Overview** blade.
6. Open **Certificates & secrets** > **Client secrets** > **New client secret**, select an
   expiration period (Microsoft recommends 12 months or fewer), and copy the secret **Value**
   immediately.

New Entra app registrations include the delegated Microsoft Graph `User.Read` permission by
default, which Dex uses to read display names and email addresses. If your tenant disables user
consent, grant admin consent under **API permissions** > **Grant admin consent**.

## 2. Add the provider in Ilune

On **User management** > **Sign-in**, under **Add a sign-in provider**, select **Microsoft Entra
ID**, enter **Button text**, **Tenant ID**, **Client ID**, and **Client secret**, and select
**Add provider** (or register it via the API):

```sh
curl -X POST http://127.0.0.1:8080/api/v1/sign-in/providers \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{
        "type": "entra",
        "name": "Contoso staff",
        "client_id": "<client_id>",
        "client_secret": "<client_secret_value>",
        "tenant_id": "<tenant_id>"
      }'
```

| Field | Value |
| --- | --- |
| `name` | Sign-in button label shown in Dex (up to 64 characters) |
| `client_id` | Entra **Application (client) ID** |
| `client_secret` | Required client secret **Value** (not the Secret ID) |
| `tenant_id` | Required Entra **Directory (tenant) ID** UUID or verified tenant domain (such as `contoso.onmicrosoft.com`). Multitenant aliases `common`, `organizations`, and `consumers` are rejected |

## 3. Restrict who can sign in

By default, any user in the Entra tenant can authenticate and wait in a pending state until an
Administrator grants an Ilune role (see [After people sign in](index.md#after-people-sign-in)). To
restrict sign-in to specific users or groups in Entra ID, open the app under **Enterprise
applications**, set **Assignment required?** to **Yes** under **Properties**, and assign authorized
users or groups under **Users and groups**.

## Rotate the client secret

Before the Entra client secret expires, create a replacement secret under **Certificates &
secrets**, then select **Replace secret** on the provider's row under **User management** >
**Sign-in**. Through the API, send all of the provider's settings with the new secret, because
`PUT` replaces every setting:

```sh
curl -X PUT http://127.0.0.1:8080/api/v1/sign-in/providers/<provider_id> \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{
        "type": "entra",
        "name": "Contoso staff",
        "client_id": "<client_id>",
        "client_secret": "<new_client_secret_value>",
        "tenant_id": "<tenant_id>"
      }'
```

Delete the old secret in Entra ID after confirming sign-in succeeds.

## Troubleshooting

| Message | Cause | Fix |
| --- | --- | --- |
| `tenant_id must name your tenant: common, organizations and consumers let any Microsoft account sign in` | The tenant field is set to `common`, `organizations`, or `consumers`. | Enter your own **Directory (tenant) ID** or a verified domain name of the tenant. |
| `tenant_id must be the tenant's ID (a GUID) or one of its domain names` | The value is neither a GUID nor a domain name. | Copy the **Directory (tenant) ID** from the app registration's **Overview** blade. |
| `client_secret is required for this provider` | The client secret field is empty. | Enter the client secret **Value** (not its Secret ID). |

Ilune returns these messages when you add or update a provider.

## Limitations

- Because Entra email attributes can be modified and are not guaranteed verified across all
  configurations, Ilune identifies Entra users strictly by immutable directory subject ID rather
  than email address.
- Ilune configures Dex's Entra connector with client secrets over the admin API; certificate or
  federated OIDC client credentials require static Dex file configuration instead.
