// Package vault is the Ilune connector for HashiCorp Vault. It reads AppRole,
// JWT and Kubernetes roles, with their policies and trusts, and the metadata of
// secret IDs and KV version 2 secrets. It never reads a secret value, a secret
// ID or a token.
package vault

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.2.0"

// Coverage unit kinds. Every unit has the single sub-scope "cluster".
const (
	UnitAppRoleRoles    = "approle_roles"
	UnitJWTRoles        = "jwt_roles"
	UnitKubernetesRoles = "kubernetes_roles"
	UnitKVSecrets       = "kv_secrets"
)

const (
	subScopeCluster = "cluster"
	configAddress   = "address"
)

const (
	kindAppRoleRole    = "vault.approle_role"
	kindJWTRole        = "vault.jwt_role"
	kindKubernetesRole = "vault.kubernetes_role"
	kindKVSecret       = "vault.kv_secret"
)

// Auth method types, as sys/auth reports them. The same JWT plugin is called
// "jwt" or "oidc", and an "oidc" mount can also hold roles for software.
const (
	methodAppRole    = "approle"
	methodJWT        = "jwt"
	methodOIDC       = "oidc"
	methodKubernetes = "kubernetes"
)

// Connector reads HashiCorp Vault.
type Connector struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// New returns the Vault connector.
func New() *Connector {
	return &Connector{now: time.Now}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "vault",
		DisplayName: "HashiCorp Vault",
		Hosts:       fetch.SettingHosts(configAddress, ""),
		Version:     Version,
		Namespaces: []string{
			"vault-approle", "vault-jwt-role", "vault-k8s-role", "vault-secret-id",
			"vault-policy-grant", "vault-trust", "vault-kv-secret",
		},
		IdentityKinds: []string{kindAppRoleRole, kindJWTRole, kindKubernetesRole},
		SignIn:        sdk.SignIn{AuthMethods: []string{"vault"}},
		Units:         units(),
		Config: []sdk.ConfigField{{
			Name:     configAddress,
			Help:     "the Vault address, such as https://vault.example.com:8200",
			Required: true,
		}},
		// Vault offers the AppRole secret ID lookup only as a POST. It returns
		// the secret ID's metadata and changes nothing.
		ReadOnlyPosts: []string{"/secret-id-accessor/lookup"},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {
				"mount":          sdk.AttrString,
				"role_name":      sdk.AttrString,
				"bind_secret_id": sdk.AttrBool,
			},
			record.TypeCredential: {
				"valid_from": sdk.AttrString,
			},
			record.TypeSecretEntry: {
				"mount":           sdk.AttrString,
				"current_version": sdk.AttrNumber,
				"version_count":   sdk.AttrNumber,
			},
			record.TypeRelationship: {
				"grant":      sdk.AttrRef,
				"grant_kind": sdk.AttrString,
				"privileged": sdk.AttrBool,
				"issuer":     sdk.AttrString,
				"subject":    sdk.AttrString,
				"audiences":  sdk.AttrStrings,
			},
		},
	}
}

var (
	appRoleTypes = []record.Type{
		record.TypeIdentity, record.TypeCredential, record.TypeRelationship,
	}
	roleTypes = []record.Type{record.TypeIdentity, record.TypeRelationship}
)

// units declares the units. Vault has no permission names, so Permissions lists
// the capabilities that a Vault policy must grant. {mount} stands for each auth
// method of the unit's type.
func units() []sdk.UnitKind {
	return []sdk.UnitKind{
		{
			ID: UnitAppRoleRoles, SubScope: subScopeCluster, Produces: appRoleTypes,
			Relationships: []record.Rel{record.RelHasPermission},
			Permissions: []string{
				`read on sys/auth`,
				`list on auth/{mount}/role`,
				`read on auth/{mount}/role/*`,
				`list on auth/{mount}/role/+/secret-id`,
				`update on auth/{mount}/role/+/secret-id-accessor/lookup`,
			},
		},
		{
			ID: UnitJWTRoles, SubScope: subScopeCluster, Produces: roleTypes,
			Relationships: []record.Rel{record.RelFederatedWith, record.RelHasPermission},
			Permissions: []string{
				`read on sys/auth`, `read on auth/{mount}/config`,
				`list on auth/{mount}/role`, `read on auth/{mount}/role/*`,
			},
		},
		{
			ID: UnitKubernetesRoles, SubScope: subScopeCluster, Produces: roleTypes,
			Relationships: []record.Rel{record.RelFederatedWith, record.RelHasPermission},
			Permissions: []string{
				`read on sys/auth`, `read on auth/{mount}/config`,
				`list on auth/{mount}/role`, `read on auth/{mount}/role/*`,
			},
		},
		{
			ID: UnitKVSecrets, SubScope: subScopeCluster,
			Produces: []record.Type{record.TypeSecretEntry},
			Permissions: []string{
				`read on sys/mounts`,
				`list on {mount}/metadata/*`,
				`read on {mount}/metadata/*`,
			},
		},
	}
}

// unitPlan sets the order of the units and the auth method types that each one
// reads.
var unitPlan = []struct {
	id        string
	methods   []string
	enumerate func(*scan, authMount) error
}{
	{UnitAppRoleRoles, []string{methodAppRole}, (*scan).appRoleMount},
	{UnitJWTRoles, []string{methodJWT, methodOIDC}, (*scan).jwtMount},
	{UnitKubernetesRoles, []string{methodKubernetes}, (*scan).kubernetesMount},
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeCluster)
}

// baseURL checks the configured address. It must use https, because a
// credential is never sent over http.
func baseURL(address string) (string, error) {
	parsed, err := fetch.BaseURL("vault address", address, "https://vault.example.com:8200")
	if err != nil {
		return "", err
	}
	if parsed.Path != "" {
		return "", fmt.Errorf("vault address %s must not have a path", fetch.Quoted(address))
	}
	return parsed.String(), nil
}

func (c *Connector) client(req sdk.Request) (*client, error) {
	base, err := baseURL(req.Config[configAddress])
	if err != nil {
		return nil, err
	}
	return &client{http: &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep}, base: base}, nil
}

// Discover implements sdk.Connector.
func (c *Connector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	vault, err := c.client(req)
	if err != nil {
		return err
	}
	s := &scan{Run: fetch.Run{Ctx: ctx, Emit: emit}, vault: vault, now: c.now().UTC()}
	requested := map[record.Unit]bool{}
	for _, unit := range req.Scope {
		requested[unit] = true
	}
	for _, step := range unitPlan {
		if !requested[instance(step.id)] {
			continue
		}
		err := s.Unit(instance(step.id), func() error {
			return s.eachMount(step.methods, step.enumerate)
		})
		if err != nil {
			return err
		}
	}
	if requested[instance(UnitKVSecrets)] {
		return s.Unit(instance(UnitKVSecrets), s.kvSecrets)
	}
	return nil
}

// Check implements sdk.Connector. It lists the auth methods, then the roles of
// each method of a unit's type, then the top folder of each KV version 2
// engine.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	vault, err := c.client(req)
	if err != nil {
		return nil, err
	}
	permissions := map[string][]string{}
	for _, unit := range units() {
		permissions[unit.ID] = unit.Permissions
	}
	mounts, mountsErr := readMounts(ctx, vault)
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		err := mountsErr
		if err == nil {
			err = probeRoles(ctx, vault, mounts, step.methods)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		predictions = append(predictions, predict(instance(step.id), err, permissions[step.id]))
	}
	kvErr := probeKV(ctx, vault)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return append(predictions,
		predict(instance(UnitKVSecrets), kvErr, permissions[UnitKVSecrets])), nil
}

func probeRoles(ctx context.Context, vault *client, mounts []authMount, methods []string) error {
	for _, mount := range mounts {
		if !slices.Contains(methods, mount.Type) {
			continue
		}
		if _, err := vault.list(ctx, mount.rolesPath()); err != nil {
			return err
		}
	}
	return nil
}

func predict(unit record.Unit, err error, permissions []string) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "Vault did not accept the token: check the credential and that its token " +
				"has not expired",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "grant the Ilune token a Vault policy with " + strings.Join(permissions, ", "),
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
