# Kubernetes (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

Ilune reads a cluster's service accounts, the legacy token secrets that sign in as them, the role
bindings that grant them access, and the names and dates of other secrets. It asks for secret
metadata only, so secret data is never sent. But Kubernetes has no metadata-only permission: the
`list secrets` permission those two areas need would also let the holder read secret data, so it
is in a separate role you apply only if you want them. The roles are in
[Permissions](#permissions). Bind the required role to a service account for Ilune, and the
optional one only if you want its two areas.

```yaml
sources:
  my-cluster:
    integration: "kubernetes"
    credential:
      type: "bearer_token"              # or kubernetes_token_file inside the cluster
      secret_env: "ILUNE_KUBERNETES_TOKEN"
    hosts: ["k8s.example.com"]
    ca_file: "/path/to/cluster-ca.pem"  # the cluster's CA, when it is not publicly trusted
    settings:
      server: "https://k8s.example.com:6443"
    env: "production"
```

`kubernetes_token_file` reads the token before every request, so a projected token that rotates
keeps working. It defaults to the pod's own service account token.

## Permissions

Ilune uses two ClusterRoles:

- `ilune-reader` is required. It covers the required `service_accounts` area and the optional
  `role_bindings` area.
- `ilune-secrets-reader` is optional. It adds `list secrets`, which only the
  `service_account_tokens` and `secrets` areas need. Kubernetes has no permission that lists
  secrets without their data, so `list secrets` also lets the holder read the data of every
  secret in the cluster. Apply and bind this role only if you want those two areas. Without it,
  Ilune reports them `skipped` with the reason `permission_missing`.

Save each role that you want and apply it with `kubectl apply -f`, then bind it to Ilune's
service account with the commands after the roles.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ilune-reader
rules:
  # The kube-system namespace's UID identifies the cluster in every key.
  - apiGroups: [""]
    resources: [namespaces]
    resourceNames: [kube-system]
    verbs: [get]
  - apiGroups: [""]
    resources: [serviceaccounts]
    verbs: [list]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [rolebindings, clusterrolebindings]
    verbs: [list]
```

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ilune-secrets-reader
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [list]
```

Bind the roles to Ilune's service account. Replace `<namespace>` and `<service_account>` with the
namespace and name of that service account. Run the second command only if you applied
`ilune-secrets-reader`:

```sh
kubectl create clusterrolebinding ilune-reader --clusterrole=ilune-reader --serviceaccount=<namespace>:<service_account>
kubectl create clusterrolebinding ilune-secrets-reader --clusterrole=ilune-secrets-reader --serviceaccount=<namespace>:<service_account>
```

| Area | Need | Permissions |
| --- | --- | --- |
| `service_accounts` | required | `get namespaces/kube-system`, `list serviceaccounts` |
| `service_account_tokens` | optional | `get namespaces/kube-system`, `list secrets` |
| `secrets` | optional | `get namespaces/kube-system`, `list secrets` |
| `role_bindings` | optional | `get namespaces/kube-system`, `list rolebindings`, `list clusterrolebindings` |

With `ilune-secrets-reader`, Ilune asks the API server for secret metadata only, so the API
server does not send Ilune any secret data. Projected service account tokens are not stored
objects, so only legacy token secrets appear as credentials.
