package azure

import (
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// roleAccess lists the built-in roles that give access to Key Vault entries, by
// role definition ID, which is the same in every tenant. Access means reading a
// secret's value, using or releasing a key, or reading a certificate's private
// key, which Key Vault stores as a secret.
var roleAccess = map[string][]record.EntryClass{
	// Key Vault Administrator
	"00482a5a-887f-4fb3-b363-3b7fe8e74483": {
		record.ClassSecret, record.ClassKey, record.ClassCertificate,
	},
	// Key Vault Secrets Officer, Key Vault Secrets User
	"b86a8fe4-44ce-4948-aee5-eccb2c155cd7": {record.ClassSecret, record.ClassCertificate},
	"4633458b-17de-408a-b874-0445c86b69e6": {record.ClassSecret, record.ClassCertificate},
	// Key Vault Certificate User
	"db79e9a7-68ee-4b58-9aeb-b90e7c24fcba": {record.ClassCertificate},
	// Key Vault Crypto Officer, Crypto User, Crypto Service Encryption User
	// and Crypto Service Release User
	"14b46e9e-c2b7-41b4-b07b-48a6ebf60603": {record.ClassKey},
	"12338af0-0e69-4776-bea7-57ae8d297424": {record.ClassKey},
	"e147488a-f6f5-4113-8e2d-b22465e65bf6": {record.ClassKey},
	"08bbd89e-9f13-488c-ac41-acfcb10c90ab": {record.ClassKey},
}

// Access policy permissions that give access to an entry. get reads a secret,
// and also a certificate's private key through its secret. The others use or
// release a key.
var (
	policySecretAccess = []string{"all", "get"}
	policyKeyAccess    = []string{"all", "decrypt", "unwrapkey", "sign", "release"}
)

func policyAccess(policy accessPolicy) []record.EntryClass {
	var access []record.EntryClass
	if grantsAny(policy.Permissions.Secrets, policySecretAccess) {
		access = append(access, record.ClassSecret, record.ClassCertificate)
	}
	if grantsAny(policy.Permissions.Keys, policyKeyAccess) {
		access = append(access, record.ClassKey)
	}
	return access
}

func grantsAny(granted, wanted []string) bool {
	return slices.ContainsFunc(granted, func(permission string) bool {
		return slices.Contains(wanted, strings.ToLower(permission))
	})
}

// roleClasses returns the classes of entry a role gives access to. A built-in
// Key Vault role is known by its ID, and other roles by their data actions. A
// role whose definition was not read gives none.
func roleClasses(definitionID string, definitions map[string]roleDefinition) []record.EntryClass {
	if access, builtIn := roleAccess[definitionID]; builtIn {
		return access
	}
	return definitions[definitionID].entryClasses()
}

// assignmentAccess returns the classes of entry a role assignment gives access
// to at scope. access is what its role gives. In a vault that uses access
// policies it gives none, because the vault ignores roles. An assignment above
// the vaults only reaches vaults that use Azure RBAC.
func (s *scan) assignmentAccess(access []record.EntryClass, scope string) []record.EntryClass {
	if len(access) == 0 || s.rolesIgnored(scope) {
		return nil
	}
	return slices.Clone(access)
}

// vaultScope is part of the lower-case scope of every vault, and of everything
// inside one.
const vaultScope = "/providers/microsoft.keyvault/vaults/"

// rolesIgnored reports whether roles give no access at this lower-case scope.
// Roles give none inside a vault that:
//
//   - uses access policies
//   - cannot be checked, because the vaults cannot be listed
//   - is not in the list, because it was created later or deleted with its
//     role assignment left behind
//
// It is worse to claim access that someone may not have than to miss some.
func (s *scan) rolesIgnored(scope string) bool {
	if s.vaultModelUnknown(scope) {
		return true
	}
	if !strings.Contains(scope, vaultScope) {
		return false
	}
	vaults, _ := s.vaults()
	return !vaults[listedVault(vaults, scope)].Properties.RBAC
}

// vaultModelUnknown reports whether a lower-case scope is in a vault whose
// access model is unknown. This is true if the vaults cannot be listed or the
// vault is not in the list.
func (s *scan) vaultModelUnknown(scope string) bool {
	if !strings.Contains(scope, vaultScope) {
		return false
	}
	vaults, err := s.vaults()
	return err != nil || listedVault(vaults, scope) < 0
}

// listedVault returns the index of the vault that a lower-case scope is in, or
// -1. A vault with no ID matches nothing.
func listedVault(vaults []vault, scope string) int {
	return slices.IndexFunc(vaults, func(v vault) bool {
		id := strings.ToLower(v.ID)
		return id != "" && (scope == id || strings.HasPrefix(scope, id+"/"))
	})
}
