package azure

import (
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// rolePermission is one permission block of a role definition. notActions and
// notDataActions only take away from the same block, and do not deny what
// another block allows.
type rolePermission struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

// builtInRole is the type of Azure's own roles. Only those are judged by name,
// because anyone can name a custom role.
const builtInRole = "BuiltInRole"

// privilegedActions make a role privileged. They let it grant access, change
// roles, make itself User Access Administrator at the root, or give itself
// access to Key Vault data by writing an access policy or the vault. A storage
// account key gives full access to the account's data, and a shared access
// signature (SAS) can give the same, so getting either counts too.
//
// No provider is called Microsoft.EveryProvider, so only a wildcard for all
// providers, such as Owner's "*", matches those entries.
var privilegedActions = []string{
	"Microsoft.Authorization/roleAssignments/write",
	"Microsoft.Authorization/elevateAccess/action",
	"Microsoft.Authorization/roleDefinitions/write",
	"Microsoft.KeyVault/vaults/accessPolicies/write",
	"Microsoft.KeyVault/vaults/write",
	"Microsoft.Storage/storageAccounts/listKeys/action",
	"Microsoft.Storage/storageAccounts/regenerateKey/action",
	"Microsoft.Storage/storageAccounts/listAccountSas/action",
	"Microsoft.Storage/storageAccounts/listServiceSas/action",
	"Microsoft.EveryProvider/everyResource/write",
	"Microsoft.EveryProvider/everyResource/delete",
	"Microsoft.EveryProvider/everyResource/action",
}

// Key Vault data actions that give access to an entry, by reading a secret's
// value or by using or releasing a key. Reading a secret also gives access to a
// certificate's private key.
var (
	secretDataActions = []string{"Microsoft.KeyVault/vaults/secrets/getSecret/action"}
	keyDataActions    = []string{
		"Microsoft.KeyVault/vaults/keys/decrypt/action",
		"Microsoft.KeyVault/vaults/keys/unwrap/action",
		"Microsoft.KeyVault/vaults/keys/sign/action",
		"Microsoft.KeyVault/vaults/keys/release/action",
	}
)

// privileged reports whether a role can allow one of the privileged actions, or
// is a built-in role named Owner, Contributor or "... Administrator".
func (d roleDefinition) privileged() bool {
	if d.Properties.Type == builtInRole && privilegedRole(d.Properties.RoleName) {
		return true
	}
	return slices.ContainsFunc(privilegedActions, d.allowsAction)
}

func (d roleDefinition) entryClasses() []record.EntryClass {
	secret := slices.ContainsFunc(secretDataActions, d.allowsDataAction)
	key := slices.ContainsFunc(keyDataActions, d.allowsDataAction)
	var classes []record.EntryClass
	if secret {
		classes = append(classes, record.ClassSecret)
	}
	if key {
		classes = append(classes, record.ClassKey)
	}
	if secret {
		classes = append(classes, record.ClassCertificate)
	}
	return classes
}

func (d roleDefinition) allowsAction(operation string) bool {
	for _, block := range d.Properties.Permissions {
		if allows(block.Actions, block.NotActions, operation) {
			return true
		}
	}
	return false
}

func (d roleDefinition) allowsDataAction(operation string) bool {
	for _, block := range d.Properties.Permissions {
		if allows(block.DataActions, block.NotDataActions, operation) {
			return true
		}
	}
	return false
}

func allows(allowed, excluded []string, operation string) bool {
	matches := func(pattern string) bool { return operationMatches(pattern, operation) }
	return slices.ContainsFunc(allowed, matches) && !slices.ContainsFunc(excluded, matches)
}

// operationMatches reports whether pattern matches the operation, ignoring
// case. A * matches any characters, including slashes.
func operationMatches(pattern, operation string) bool {
	parts := strings.Split(strings.ToLower(pattern), "*")
	rest := strings.ToLower(operation)
	if len(parts) == 1 {
		return parts[0] == rest
	}
	if !strings.HasPrefix(rest, parts[0]) {
		return false
	}
	rest = rest[len(parts[0]):]
	last := len(parts) - 1
	for _, part := range parts[1:last] {
		index := strings.Index(rest, part)
		if index < 0 {
			return false
		}
		rest = rest[index+len(part):]
	}
	return strings.HasSuffix(rest, parts[last])
}
