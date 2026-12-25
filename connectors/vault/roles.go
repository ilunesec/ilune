package vault

import (
	"fmt"
	"time"

	"github.com/ilunesec/ilune/record"
)

// These types hold only the fields that Ilune reads. These endpoints never
// return a secret ID or a token. Ilune does not read their metadata, which is
// free text.

// tokenSettings are the token fields every role type shares.
type tokenSettings struct {
	TokenPolicies []string `json:"token_policies"`
	// Policies is the old name that older Vault versions use.
	Policies []string `json:"policies"`
}

func (t tokenSettings) policies() []string {
	if len(t.TokenPolicies) > 0 {
		return t.TokenPolicies
	}
	return t.Policies
}

type appRole struct {
	tokenSettings
	BindSecretID *bool `json:"bind_secret_id"`
}

type secretIDMetadata struct {
	CreationTime   *time.Time `json:"creation_time"`
	ExpirationTime *time.Time `json:"expiration_time"`
}

type jwtConfig struct {
	BoundIssuer      string `json:"bound_issuer"`
	OIDCDiscoveryURL string `json:"oidc_discovery_url"`
}

type jwtRole struct {
	tokenSettings
	RoleType       string   `json:"role_type"`
	BoundSubject   string   `json:"bound_subject"`
	BoundAudiences []string `json:"bound_audiences"`
}

type kubernetesConfig struct {
	KubernetesHost string `json:"kubernetes_host"`
}

type kubernetesRole struct {
	tokenSettings
	ServiceAccountNames      []string `json:"bound_service_account_names"`
	ServiceAccountNamespaces []string `json:"bound_service_account_namespaces"`
}

// roleTypeJWT is for JWT roles used by software. "oidc" roles are for people
// signing in through a browser, so Ilune does not record them.
const roleTypeJWT = "jwt"

// rootPolicy is Vault's built-in policy that allows everything.
const rootPolicy = "root"

// ---------------------------------------------------------------------------
// approle_roles
// ---------------------------------------------------------------------------

func (s *scan) appRoleMount(mount authMount) error {
	roles, err := s.vault.list(s.Ctx, mount.rolesPath())
	if err != nil {
		return err
	}
	for _, name := range roles {
		var role appRole
		if err := s.vault.read(s.Ctx, mount.rolePath(name), &role); err != nil {
			return err
		}
		if err := s.appRole(mount, name, role); err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) appRole(mount authMount, name string, role appRole) error {
	unit := instance(UnitAppRoleRoles)
	key := s.roleKey("vault-approle", mount, name)
	attrs := map[string]any{"mount": mount.Path, "role_name": name}
	if role.BindSecretID != nil {
		attrs["bind_secret_id"] = *role.BindSecretID
	}
	err := s.identity(record.Identity{
		Key: key, Unit: unit, Kind: kindAppRoleRole, Category: record.CategoryWorkload,
		DisplayName: name, SourceState: record.SourceStateUnknown,
		Origin: record.OriginInternal, Attributes: attrs,
	})
	if err != nil {
		return err
	}
	if err := s.secretIDs(unit, mount, name, key); err != nil {
		return err
	}
	return s.grants(unit, key, role.policies())
}

// secretIDs records the metadata of an AppRole's secret IDs. Vault lists
// accessors, not the secret IDs, and looking up an accessor does not return the
// secret.
func (s *scan) secretIDs(unit record.Unit, mount authMount, role, holderKey string) error {
	accessors, err := s.vault.list(s.Ctx, mount.rolePath(role)+"/secret-id")
	if err != nil {
		return err
	}
	for _, accessor := range accessors {
		var secretID secretIDMetadata
		err := s.vault.lookup(s.Ctx, mount.rolePath(role)+"/secret-id-accessor/lookup",
			map[string]string{"secret_id_accessor": accessor}, &secretID)
		if err != nil {
			return err
		}
		credential := record.Credential{
			Key:         "vault-secret-id:" + s.cluster + "/" + mount.Path + role + "/" + accessor,
			Unit:        unit,
			Kind:        record.CredentialSecret,
			Holder:      record.Ref{Key: holderKey, RefKind: record.RefIdentity},
			Expiry:      expiry(secretID.ExpirationTime),
			State:       credentialState(secretID.ExpirationTime, s.now),
			Identifiers: map[string]string{"accessor": accessor},
		}
		if secretID.CreationTime != nil {
			credential.Attributes = map[string]any{
				"valid_from": secretID.CreationTime.UTC().Format(time.RFC3339),
			}
		}
		if err := s.credential(credential); err != nil {
			return err
		}
	}
	return nil
}

// neverExpires reports Vault's zero time, which it returns for a secret ID that
// never expires.
func neverExpires(t *time.Time) bool {
	return t != nil && t.IsZero()
}

func expiry(t *time.Time) string {
	switch {
	case t == nil:
		return record.ExpiryUnknown
	case neverExpires(t):
		return record.ExpiryNone
	default:
		return t.UTC().Format(time.RFC3339)
	}
}

func credentialState(expires *time.Time, now time.Time) record.CredentialState {
	switch {
	case expires == nil:
		return record.CredentialStateUnknown
	case neverExpires(expires) || now.Before(*expires):
		return record.CredentialActive
	default:
		return record.CredentialInactive
	}
}

// ---------------------------------------------------------------------------
// jwt_roles
// ---------------------------------------------------------------------------

func (s *scan) jwtMount(mount authMount) error {
	var config jwtConfig
	if err := s.vault.read(s.Ctx, "auth/"+mount.Path+"config", &config); err != nil {
		return err
	}
	// With OIDC discovery, the issuer is the same as the discovery URL.
	issuer := config.BoundIssuer
	if issuer == "" {
		issuer = config.OIDCDiscoveryURL
	}
	roles, err := s.vault.list(s.Ctx, mount.rolesPath())
	if err != nil {
		return err
	}
	for _, name := range roles {
		var role jwtRole
		if err := s.vault.read(s.Ctx, mount.rolePath(name), &role); err != nil {
			return err
		}
		if role.RoleType != roleTypeJWT {
			continue
		}
		if err := s.jwtRole(mount, name, role, issuer); err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) jwtRole(mount authMount, name string, role jwtRole, issuer string) error {
	unit := instance(UnitJWTRoles)
	key := s.roleKey("vault-jwt-role", mount, name)
	err := s.identity(record.Identity{
		Key: key, Unit: unit, Kind: kindJWTRole, Category: record.CategoryWorkload,
		DisplayName: name, SourceState: record.SourceStateUnknown,
		Origin:     record.OriginInternal,
		Attributes: map[string]any{"mount": mount.Path, "role_name": name},
	})
	if err != nil {
		return err
	}
	// A role limited by other claims has no single subject, so no trust is
	// recorded.
	if role.BoundSubject != "" && issuer != "" {
		trust := record.Relationship{
			Key:  s.roleKey("vault-trust", mount, name),
			Unit: unit,
			Rel:  record.RelFederatedWith,
			From: record.Ref{Key: key},
			// Use the same key as the Entra connector, so that a workload
			// trusted by both sources shows as one.
			To: record.Ref{
				Key:     "oidc-subject:" + issuer + "|" + role.BoundSubject,
				RefKind: record.RefExternalSubject,
			},
			Attributes: map[string]any{"issuer": issuer, "subject": role.BoundSubject},
		}
		if len(role.BoundAudiences) > 0 {
			trust.Attributes["audiences"] = role.BoundAudiences
		}
		if err := s.relationship(trust); err != nil {
			return err
		}
	}
	return s.grants(unit, key, role.policies())
}

// ---------------------------------------------------------------------------
// kubernetes_roles
// ---------------------------------------------------------------------------

func (s *scan) kubernetesMount(mount authMount) error {
	var config kubernetesConfig
	if err := s.vault.read(s.Ctx, "auth/"+mount.Path+"config", &config); err != nil {
		return err
	}
	roles, err := s.vault.list(s.Ctx, mount.rolesPath())
	if err != nil {
		return err
	}
	for _, name := range roles {
		var role kubernetesRole
		if err := s.vault.read(s.Ctx, mount.rolePath(name), &role); err != nil {
			return err
		}
		if err := s.kubernetesRole(mount, name, role, config.KubernetesHost); err != nil {
			return err
		}
	}
	return nil
}

// maxRolePairs limits the trusts recorded for one Kubernetes role. There is one
// for each pair of its namespaces and service account names.
const maxRolePairs = 10_000

func (s *scan) kubernetesRole(
	mount authMount, name string, role kubernetesRole, host string,
) error {
	unit := instance(UnitKubernetesRoles)
	key := s.roleKey("vault-k8s-role", mount, name)
	err := s.identity(record.Identity{
		Key: key, Unit: unit, Kind: kindKubernetesRole, Category: record.CategoryWorkload,
		DisplayName: name, SourceState: record.SourceStateUnknown,
		Origin:     record.OriginInternal,
		Attributes: map[string]any{"mount": mount.Path, "role_name": name},
	})
	if err != nil {
		return err
	}
	// Vault accepts any of the names in any of the namespaces, and "*" is kept
	// as written. A role over maxRolePairs keeps its policies but not its
	// trusts, and the unit ends partial.
	pairs := len(role.ServiceAccountNamespaces) * len(role.ServiceAccountNames)
	if pairs > maxRolePairs {
		s.Limit()
		err := s.Warn(record.Warning{
			Code: "role_too_large", Unit: unit, Count: 1,
			Message: fmt.Sprintf("Kubernetes role %s on %s binds %d namespace and service "+
				"account pairs, more than %d; its bindings were not recorded", name, mount.Path,
				pairs, maxRolePairs),
		})
		if err != nil {
			return err
		}
		return s.grants(unit, key, role.policies())
	}
	for _, namespace := range role.ServiceAccountNamespaces {
		for _, account := range role.ServiceAccountNames {
			if err := s.Ctx.Err(); err != nil {
				return err
			}
			subject := "system:serviceaccount:" + namespace + ":" + account
			err := s.relationship(record.Relationship{
				Key:  s.roleKey("vault-trust", mount, name) + "|" + namespace + "/" + account,
				Unit: unit,
				Rel:  record.RelFederatedWith,
				From: record.Ref{Key: key},
				To: record.Ref{
					Key:         "k8s-serviceaccount:" + host + "|" + namespace + "/" + account,
					RefKind:     record.RefExternalSubject,
					DisplayName: namespace + "/" + account,
				},
				Attributes: map[string]any{"issuer": host, "subject": subject},
			})
			if err != nil {
				return err
			}
		}
	}
	return s.grants(unit, key, role.policies())
}

// ---------------------------------------------------------------------------
// policies
// ---------------------------------------------------------------------------

// grants records each policy that a role's tokens get. Vault adds the default
// policy unless the role opts out, but it is recorded only if the role lists
// it.
func (s *scan) grants(unit record.Unit, roleKey string, policies []string) error {
	for _, policy := range policies {
		// The key cannot be the same for two different grants. Policy names may
		// contain "/" but role names may not, and Vault does not allow one auth
		// mount inside another (checked with Vault 1.19).
		err := s.relationship(record.Relationship{
			Key:  "vault-policy-grant:" + roleKey + "/" + policy,
			Unit: unit,
			Rel:  record.RelHasPermission,
			From: record.Ref{Key: roleKey},
			To: record.Ref{
				Key: "vault-cluster:" + s.cluster, RefKind: record.RefResource,
				DisplayName: "vault cluster",
			},
			Attributes: map[string]any{
				"grant": record.Ref{
					Key:         "vault-policy:" + s.cluster + "/" + policy,
					RefKind:     record.RefDefinition,
					DisplayName: policy,
				},
				"grant_kind": "policy",
				"privileged": policy == rootPolicy,
			},
		})
		if err != nil {
			return err
		}
	}
	return nil
}
