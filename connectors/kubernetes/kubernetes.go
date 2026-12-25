// Package kubernetes is the Ilune connector for Kubernetes. It reads service
// accounts, their legacy token secrets, role bindings and the metadata of all
// other secrets. It only asks for the metadata of secrets, so secret data never
// reaches Ilune.
package kubernetes

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.1.0"

// Coverage unit kinds. Every unit has the single sub-scope "cluster".
const (
	UnitServiceAccounts      = "service_accounts"
	UnitServiceAccountTokens = "service_account_tokens"
	UnitSecrets              = "secrets"
	UnitRoleBindings         = "role_bindings"
)

const (
	subScopeCluster = "cluster"
	configServer    = "server"
	kindAccount     = "kubernetes.service_account"
	kindSecret      = "kubernetes.secret" //nolint:gosec // G101: a name, not a credential.
	// metadataOnly asks the API server for metadata only, so that it never
	// sends secret data.
	metadataOnly = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
)

const (
	namespaceAccount = "k8s-sa"
	namespaceToken   = "k8s-sa-token" //nolint:gosec // G101: a name, not a credential.
	namespaceSecret  = "k8s-secret"
	namespaceBinding = "k8s-binding"
)

// Connector reads Kubernetes.
type Connector struct {
	sleep func(context.Context, time.Duration) error
}

// New returns the Kubernetes connector.
func New() *Connector {
	return &Connector{}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:            "kubernetes",
		DisplayName:   "Kubernetes",
		Hosts:         fetch.SettingHosts(configServer, ""),
		Version:       Version,
		Namespaces:    []string{namespaceAccount, namespaceToken, namespaceSecret, namespaceBinding},
		IdentityKinds: []string{kindAccount},
		SignIn:        sdk.SignIn{AuthMethods: []string{"kubernetes", "bearer"}},
		Units:         units(),
		Config: []sdk.ConfigField{{
			Name:     configServer,
			Help:     "the API server address, such as https://k8s.example.com:6443",
			Required: true,
		}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {
				"namespace":       sdk.AttrString,
				"automount_token": sdk.AttrBool,
			},
			record.TypeCredential: {
				"namespace": sdk.AttrString,
			},
			record.TypeSecretEntry: {
				"namespace": sdk.AttrString,
			},
			record.TypeRelationship: {
				"grant":      sdk.AttrRef,
				"grant_kind": sdk.AttrString,
				"privileged": sdk.AttrBool,
				"binding":    sdk.AttrString,
			},
		},
	}
}

// clusterPermission reads the kube-system namespace, whose UID identifies the
// cluster in every key.
const clusterPermission = "get namespaces/kube-system"

func units() []sdk.UnitKind {
	return []sdk.UnitKind{
		{
			ID: UnitServiceAccounts, SubScope: subScopeCluster, Required: true,
			Produces:    []record.Type{record.TypeIdentity},
			Permissions: []string{clusterPermission, "list serviceaccounts"},
		},
		{
			ID: UnitServiceAccountTokens, SubScope: subScopeCluster,
			Produces:    []record.Type{record.TypeCredential},
			Permissions: []string{clusterPermission, "list secrets"},
		},
		{
			ID: UnitSecrets, SubScope: subScopeCluster,
			Produces:    []record.Type{record.TypeSecretEntry},
			Permissions: []string{clusterPermission, "list secrets"},
		},
		{
			ID: UnitRoleBindings, SubScope: subScopeCluster,
			Produces:      []record.Type{record.TypeRelationship},
			Relationships: []record.Rel{record.RelHasPermission},
			Permissions: []string{
				clusterPermission, "list rolebindings", "list clusterrolebindings",
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeCluster)
}

// These hints name the ClusterRole to bind when Check is refused. ilune-reader
// cannot list secrets, so secrets have their own role, ilune-secrets-reader. It
// is optional, because anyone who can list secrets can also read their data.
// connectors/kubernetes/SETUP.md describes both roles.
const (
	readerHint = "bind Ilune's service account to the ilune-reader ClusterRole. " +
		"See connectors/kubernetes/SETUP.md"
	secretsReaderHint = "apply the optional ilune-secrets-reader ClusterRole and bind " +
		"Ilune's service account to it, only if you want this area: list secrets also lets " +
		"the holder read every secret's data. See connectors/kubernetes/SETUP.md"
)

// unitPlan sets the order of the units. probes are all the lists a unit reads,
// and hint tells the user what to do if they are refused.
var unitPlan = []struct {
	id        string
	enumerate func(*scan) error
	probes    []string
	hint      string
}{
	{UnitServiceAccounts, (*scan).serviceAccounts, []string{"/api/v1/serviceaccounts"}, readerHint},
	{
		UnitServiceAccountTokens, (*scan).tokenSecrets,
		[]string{"/api/v1/secrets"},
		secretsReaderHint,
	},
	{UnitSecrets, (*scan).secrets, []string{"/api/v1/secrets"}, secretsReaderHint},
	{UnitRoleBindings, (*scan).roleBindings, []string{
		rbacPath + "/clusterrolebindings", rbacPath + "/rolebindings",
	}, readerHint},
}

func baseURL(server string) (string, error) {
	parsed, err := fetch.BaseURL(configServer, server, "https://k8s.example.com:6443")
	if err != nil {
		return "", err
	}
	if parsed.Path != "" {
		return "", fmt.Errorf("%s %q must not have a path", configServer, parsed.String())
	}
	return parsed.String(), nil
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	base, err := baseURL(req.Config[configServer])
	if err != nil {
		return nil, err
	}
	return &scan{
		Run:  fetch.Run{Ctx: ctx},
		base: base,
		api:  &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep},
		metadata: &fetch.Client{
			HTTP: req.HTTP, Sleep: c.sleep, Header: http.Header{"Accept": {metadataOnly}},
		},
	}, nil
}

// Discover implements sdk.Connector.
func (c *Connector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return err
	}
	s.Emit = emit
	requested := map[record.Unit]bool{}
	for _, unit := range req.Scope {
		requested[unit] = true
	}
	for _, step := range unitPlan {
		if !requested[instance(step.id)] {
			continue
		}
		if err := s.run(instance(step.id), step.enumerate); err != nil {
			return err
		}
	}
	return nil
}

// Check implements sdk.Connector. It reads the cluster ID, then asks each
// unit's lists for one item.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	clusterErr := s.loadCluster()
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		// Every unit reads the cluster ID, which ilune-reader grants.
		probeErr, hint := clusterErr, readerHint
		if clusterErr == nil {
			hint = step.hint
		}
		for _, probe := range step.probes {
			if probeErr != nil {
				break
			}
			_, probeErr = s.metadata.Get(ctx, s.base+probe+"?limit=1", nil)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		predictions = append(predictions, predict(instance(step.id), probeErr, hint))
	}
	return predictions, nil
}

func predict(unit record.Unit, err error, hint string) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "the API server did not accept the token: check that it is valid, has not " +
				"expired and was issued by the cluster that the server setting names",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient, Detail: hint,
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
