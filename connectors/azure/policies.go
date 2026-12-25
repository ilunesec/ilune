package azure

import (
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// accessPolicies records each access policy as a grant. A vault that uses Azure
// RBAC ignores its access policies, so they are not recorded.
func (s *scan) accessPolicies() error {
	vaults, err := s.vaults()
	if err != nil {
		return err
	}
	for _, v := range vaults {
		if v.Properties.RBAC {
			continue
		}
		for _, policy := range v.Properties.AccessPolicies {
			grant := policyGrant(v, policy, instanceOf(UnitVaults, s.subscription))
			if err := s.Track(s.Emit.Relationship(grant)); err != nil {
				return err
			}
		}
	}
	return nil
}

// policyGrant uses the same key for the grantee as the Entra ID connector, so
// that the two link up.
func policyGrant(v vault, policy accessPolicy, unit record.Unit) record.Relationship {
	tenant := strings.ToLower(policy.TenantID)
	object := strings.ToLower(policy.ObjectID)
	attributes := map[string]any{
		"grant_kind":              "policy",
		"privileged":              privileged(policy),
		"secret_permissions":      lower(policy.Permissions.Secrets),
		"key_permissions":         lower(policy.Permissions.Keys),
		"certificate_permissions": lower(policy.Permissions.Certificates),
	}
	key := namespaceAccessPolicy + ":" + strings.ToLower(v.ID) + "/" + object
	if policy.ApplicationID != "" {
		application := strings.ToLower(policy.ApplicationID)
		attributes["on_behalf_of"] = record.Ref{
			Key: "entra-app:" + application, RefKind: record.RefIdentity,
		}
		// A vault can have a policy for an object and more for the object
		// acting through an application. Each is its own grant.
		key += "/" + application
	}
	return record.Relationship{
		Key:        key,
		Unit:       unit,
		Rel:        record.RelHasPermission,
		From:       record.Ref{Key: "entra-object:" + tenant + "/" + object},
		To:         v.store(),
		Access:     policyAccess(policy),
		Attributes: attributes,
	}
}

func lower(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, strings.ToLower(value))
	}
	slices.Sort(out)
	return out
}

// A grant with any of these permissions is privileged. They read, change or
// delete secrets, use, import or delete keys, or import, delete or manage the
// issuers of certificates.
var (
	privilegedSecrets = []string{"all", "get", "set", "delete", "purge", "restore"}
	privilegedKeys    = []string{
		"all", "decrypt", "unwrapkey", "sign", "release", "purge", "delete", "import",
	}
	privilegedCertificates = []string{"all", "delete", "purge", "import", "manageissuers"}
)

func privileged(policy accessPolicy) bool {
	for _, check := range []struct {
		granted, privileged []string
	}{
		{policy.Permissions.Secrets, privilegedSecrets},
		{policy.Permissions.Keys, privilegedKeys},
		{policy.Permissions.Certificates, privilegedCertificates},
	} {
		for _, permission := range check.granted {
			if slices.Contains(check.privileged, strings.ToLower(permission)) {
				return true
			}
		}
	}
	return false
}
