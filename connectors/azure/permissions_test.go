package azure

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

const assignWrite = "Microsoft.Authorization/roleAssignments/write"

func TestOperationMatches(t *testing.T) {
	tests := []struct {
		pattern, operation string
		want               bool
	}{
		{"*", assignWrite, true},
		{"microsoft.authorization/ROLEASSIGNMENTS/Write", assignWrite, true},
		{"Microsoft.Authorization/*", assignWrite, true},
		{"Microsoft.Authorization/*/write", assignWrite, true},
		{"*/write", assignWrite, true},
		{"*/read", assignWrite, false},
		{"Microsoft.Authorization/*/read", assignWrite, false},
		{"Microsoft.KeyVault/*", assignWrite, false},
		{"Microsoft.Authorization/roleAssignments", assignWrite, false},
		{"Microsoft.*/vaults/*/action", "Microsoft.KeyVault/vaults/keys/sign/action", true},
		{"Microsoft.*/vaults/*/action", "Microsoft.KeyVault/vaults/keys/sign/read", false},
		{"a*b*a", "aba", true},
		{"ab*ba", "aba", false},
		{"a*a", "a", false},
		{"a*b*a", "abba", true},
		{"", "", true},
		{"", "x", false},
	}
	for _, tt := range tests {
		if got := operationMatches(tt.pattern, tt.operation); got != tt.want {
			t.Errorf("operationMatches(%q, %q) = %v, want %v", tt.pattern, tt.operation, got, tt.want)
		}
	}
}

func definition(roleType, name string, blocks ...rolePermission) roleDefinition {
	var d roleDefinition
	d.Properties.Type = roleType
	d.Properties.RoleName = name
	d.Properties.Permissions = blocks
	return d
}

const customRole = "CustomRole"

func TestRolePrivilegeFollowsWhatTheRoleAllows(t *testing.T) {
	tests := []struct {
		name string
		role roleDefinition
		want bool
	}{
		{"custom role with *", definition(customRole, "Platform Helper",
			rolePermission{Actions: []string{"*"}}), true},
		{"custom role that writes role assignments", definition(customRole, "Deployer",
			rolePermission{Actions: []string{"Microsoft.Authorization/roleAssignments/write"}}), true},
		{"custom role that elevates access", definition(customRole, "Break Glass",
			rolePermission{Actions: []string{"Microsoft.Authorization/elevateAccess/Action"}}), true},
		{"custom role that writes role definitions", definition(customRole, "Role Editor",
			rolePermission{Actions: []string{"Microsoft.Authorization/roleDefinitions/write"}}), true},
		{"custom role with Microsoft.Authorization/*", definition(customRole, "Access Helper",
			rolePermission{Actions: []string{"*/read", "Microsoft.Authorization/*"}}), true},
		{"custom role that writes access policies", definition(customRole, "Vault Helper",
			rolePermission{Actions: []string{"Microsoft.KeyVault/vaults/accessPolicies/*"}}), true},
		{"custom role that writes vaults", definition(customRole, "Vault Operator",
			rolePermission{Actions: []string{"*/read", "Microsoft.KeyVault/vaults/write"}}), true},
		{
			"custom role that writes every provider but Key Vault and access",
			definition(customRole, "Writer", rolePermission{
				Actions:    []string{"*/write"},
				NotActions: []string{"Microsoft.Authorization/*", "Microsoft.KeyVault/*"},
			}), true,
		},
		{"custom role that deletes in every provider", definition(customRole, "Cleaner",
			rolePermission{Actions: []string{"*/read", "*/delete"}}), true},
		{"custom role that runs every provider's actions", definition(customRole, "Runner",
			rolePermission{Actions: []string{"*/read", "*/action"}}), true},
		{"custom role that writes one provider", definition(customRole, "Web Writer",
			rolePermission{Actions: []string{"Microsoft.Web/*/write"}}), false},
		{"custom role whose notActions take the grant away", definition(customRole, "Reviewer",
			rolePermission{
				Actions: []string{"Microsoft.Authorization/*"},
				NotActions: []string{
					"Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action",
				},
			}), false},
		{"notActions of one block leave another block's grant", definition(customRole, "Split",
			rolePermission{
				Actions:    []string{"*/read"},
				NotActions: []string{"Microsoft.Authorization/*"},
			},
			rolePermission{Actions: []string{"Microsoft.Authorization/roleAssignments/write"}}), true},
		{"read-only custom role named like an administrator", definition(customRole,
			"Report Administrator", rolePermission{Actions: []string{"*/read"}}), false},
		{"read-only custom role named Owner", definition(customRole, "Owner",
			rolePermission{Actions: []string{"*/read"}}), false},
		{"custom role with only data actions", definition(customRole, "Secret Reader",
			rolePermission{DataActions: []string{"*"}}), false},
		{"custom role with no permissions", definition(customRole, "Empty"), false},
		{"built-in Owner by name", definition(builtInRole, "Owner"), true},
		{"built-in Administrator by name", definition(builtInRole,
			"Key Vault Administrator"), true},
		{"custom role that lists storage account keys", definition(customRole, "Key Lister",
			rolePermission{Actions: []string{"microsoft.storage/storageaccounts/listkeys/action"}}), true},
		{"custom role that regenerates storage account keys", definition(customRole, "Rotator",
			rolePermission{Actions: []string{
				"Microsoft.Storage/storageAccounts/regenerateKey/action",
			}}), true},
		{"custom role that creates account SAS", definition(customRole, "Account Sharer",
			rolePermission{Actions: []string{
				"Microsoft.Storage/storageAccounts/listAccountSas/action",
			}}), true},
		{"custom role that creates service SAS", definition(customRole, "Service Sharer",
			rolePermission{Actions: []string{
				"microsoft.storage/storageaccounts/listservicesas/action",
			}}), true},
		{"custom role with every storage action", definition(customRole, "Storage Helper",
			rolePermission{Actions: []string{"Microsoft.Storage/*"}}), true},
		{"custom role whose notActions take the storage keys and SAS away", definition(customRole,
			"Storage Editor", rolePermission{
				Actions: []string{"Microsoft.Storage/*"},
				NotActions: []string{
					"Microsoft.Storage/storageAccounts/listKeys/action",
					"Microsoft.Storage/storageAccounts/regenerateKey/action",
					"Microsoft.Storage/storageAccounts/listAccountSas/action",
					"Microsoft.Storage/storageAccounts/listServiceSas/action",
				},
			}), false},
		{"custom role that writes storage accounts", definition(customRole, "Account Editor",
			rolePermission{Actions: []string{"Microsoft.Storage/storageAccounts/write"}}), false},
		{"built-in role with a provider's actions", definition(builtInRole, "Web Plan Contributor",
			rolePermission{Actions: []string{"Microsoft.Web/serverfarms/*"}}), false},
		{"built-in role that also lists storage account keys", definition(builtInRole,
			"Virtual Machine Contributor", rolePermission{Actions: []string{
				"Microsoft.Compute/*", "Microsoft.Storage/storageAccounts/listKeys/action",
			}}), true},
		{"built-in role that writes access policies", definition(builtInRole,
			"Key Vault Contributor", rolePermission{Actions: []string{"Microsoft.KeyVault/*"}}), true},
		{"built-in Reader", definition(builtInRole, "Reader",
			rolePermission{Actions: []string{"*/read"}}), false},
	}
	for _, tt := range tests {
		if got := tt.role.privileged(); got != tt.want {
			t.Errorf("%s: privileged = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestRoleEntryClassesFollowItsDataActions(t *testing.T) {
	secrets := []record.EntryClass{record.ClassSecret, record.ClassCertificate}
	keys := []record.EntryClass{record.ClassKey}
	all := []record.EntryClass{record.ClassSecret, record.ClassKey, record.ClassCertificate}
	tests := []struct {
		name  string
		block rolePermission
		want  []record.EntryClass
	}{
		{"getSecret", rolePermission{
			DataActions: []string{"Microsoft.KeyVault/vaults/secrets/getSecret/action"},
		}, secrets},
		{"secrets wildcard", rolePermission{
			DataActions: []string{"Microsoft.KeyVault/vaults/secrets/*"},
		}, secrets},
		{"every data action", rolePermission{DataActions: []string{"*"}}, all},
		{"decrypt", rolePermission{
			DataActions: []string{"Microsoft.KeyVault/vaults/keys/decrypt/action"},
		}, keys},
		{"unwrap", rolePermission{
			DataActions: []string{"Microsoft.KeyVault/vaults/keys/unwrap/action"},
		}, keys},
		{"sign in another case", rolePermission{
			DataActions: []string{"microsoft.keyvault/vaults/keys/SIGN/action"},
		}, keys},
		{"release", rolePermission{
			DataActions: []string{"Microsoft.KeyVault/vaults/keys/release/action"},
		}, keys},
		{"notDataActions take the secrets away", rolePermission{
			DataActions:    []string{"Microsoft.KeyVault/vaults/*"},
			NotDataActions: []string{"Microsoft.KeyVault/vaults/secrets/getSecret/action"},
		}, keys},
		{"metadata only", rolePermission{DataActions: []string{
			"Microsoft.KeyVault/vaults/secrets/readMetadata/action",
			"Microsoft.KeyVault/vaults/keys/read",
			"Microsoft.KeyVault/vaults/keys/encrypt/action",
		}}, nil},
		{"management actions only", rolePermission{Actions: []string{"*"}}, nil},
	}
	for _, tt := range tests {
		got := definition(customRole, tt.name, tt.block).entryClasses()
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: entry classes = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestRoleClassesKeepTheBuiltInFastPath(t *testing.T) {
	const certificateUser = "db79e9a7-68ee-4b58-9aeb-b90e7c24fcba"
	definitions := map[string]roleDefinition{
		certificateUser: definition(builtInRole, "Key Vault Certificate User", rolePermission{
			DataActions: []string{"Microsoft.KeyVault/vaults/secrets/getSecret/action"},
		}),
	}
	if got := roleClasses(certificateUser, definitions); !slices.Equal(got,
		[]record.EntryClass{record.ClassCertificate}) {
		t.Errorf("Key Vault Certificate User gives %v, want certificates only", got)
	}
	if got := roleClasses("99999999-0000-0000-0000-00000000000a", definitions); got != nil {
		t.Errorf("an unread role gives %v, want nothing", got)
	}
}

const roleDefinitionsPage = "/subscriptions/" + testSubscription +
	"/providers/Microsoft.Authorization/roleDefinitions?api-version=" + authorizationAPIVersion

// addDefinition adds a role definition to the last page of the subscription's
// list, so it is read only by following the list's next links.
func addDefinition(f *fakeAzure, definition string) {
	pages := f.fixture.ARM[roleDefinitionsPage]
	last := len(pages) - 1
	pages[last] = append(pages[last], json.RawMessage(definition))
}

const sharedGroupScope = "/subscriptions/" + testSubscription + "/resourceGroups/shared"

// sharedTeamRole can only be assigned in the resource group "shared", so the
// subscription's list does not have it.
const sharedTeamRole = "77777777-0000-0000-0000-000000000001"

func addSharedTeamRole(t *testing.T, f *fakeAzure) {
	t.Helper()
	addDefinition(f, `{
		"name": "`+sharedTeamRole+`",
		"properties": {
			"roleName": "Shared Team", "type": "CustomRole",
			"assignableScopes": ["`+sharedGroupScope+`"],
			"permissions": [{
				"actions": ["*/read", "Microsoft.Authorization/roleAssignments/write"],
				"dataActions": ["Microsoft.KeyVault/vaults/secrets/*"]
			}]
		}
	}`)
	addRoleAssignment(t, f, "ra-shared-team", sharedTeamRole, sharedGroupScope)
	addRoleAssignment(t, f, "ra-shared-team-2", sharedTeamRole, sharedGroupScope)
}

// A role that can only be assigned to a resource group is not in the
// subscription's list, so Ilune reads it by its ID, only once.
func TestUnlistedCustomRoleIsReadByID(t *testing.T) {
	f := newFakeAzure(t)
	addSharedTeamRole(t, f)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusComplete {
		t.Errorf("role_assignments = %+v, want complete", got)
	}
	for _, name := range []string{"ra-shared-team", "ra-shared-team-2"} {
		grant := findGrant(t, res.relationships(UnitRoleAssignments), name)
		role, _ := grant.Attributes["grant"].(map[string]any)
		if role["display_name"] != "Shared Team" || grant.Attributes["privileged"] != true ||
			!slices.Equal(grant.Access,
				[]record.EntryClass{record.ClassSecret, record.ClassCertificate}) {
			t.Errorf("%s = %+v, want Shared Team, privileged, reading secrets", name, grant)
		}
	}
	if strings.Contains(res.raw, "role_definition_unknown") {
		t.Error("a role definition was reported unknown although it was read by its ID")
	}
	if got := f.definitionReads[sharedTeamRole]; got != 1 {
		t.Errorf("the role was read by its ID %d times, want once", got)
	}
}

// A role that is refused or not found stays unknown. The area stays complete,
// because the list was read.
func TestUnreadableRoleByIDStaysUnknown(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			f := newFakeAzure(t)
			addSharedTeamRole(t, f)
			f.fail("definition:"+sharedTeamRole, status)
			res := scanSubscription(t, f)
			if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusComplete {
				t.Errorf("role_assignments = %+v, want complete", got)
			}
			grant := findGrant(t, res.relationships(UnitRoleAssignments), "ra-shared-team")
			if _, judged := grant.Attributes["privileged"]; judged {
				t.Errorf("grant = %+v, want no privileged attribute", grant)
			}
			var warned []record.Warning
			for _, w := range res.warnings() {
				if w.Code == "role_definition_unknown" {
					warned = append(warned, w)
				}
			}
			if len(warned) != 1 || warned[0].Count != 2 {
				t.Errorf("warnings = %+v, want one counting both assignments", warned)
			}
			if got := f.definitionReads[sharedTeamRole]; got != 1 {
				t.Errorf("the role was read by its ID %d times, want once", got)
			}
		})
	}
}

// Ilune does not know whether the role exists, so the area is partial. The next
// unit tries again.
func TestFailedRoleReadByIDLeavesTheAreaPartial(t *testing.T) {
	f := newFakeAzure(t)
	addSharedTeamRole(t, f)
	f.fail("definition:"+sharedTeamRole, http.StatusBadRequest)
	only := []record.Unit{unit(UnitRoleAssignments), inVault(UnitSecrets, "shared-kv")}
	res := scanScoped(t, f, testConfig(), only)
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusPartial {
		t.Errorf("role_assignments = %+v, want partial", got)
	}
	if got := f.definitionReads[sharedTeamRole]; got != 2 {
		t.Errorf("the role was read by its ID %d times, want once in each of two units", got)
	}
	grant := findGrant(t, res.relationships(UnitRoleAssignments), "ra-shared-team")
	if _, judged := grant.Attributes["privileged"]; judged {
		t.Errorf("grant = %+v, want no privileged attribute", grant)
	}
}

// Such an ID could send the request elsewhere on the host.
func TestMalformedRoleDefinitionIDIsNotRead(t *testing.T) {
	f := newFakeAzure(t)
	addRoleAssignment(t, f, "ra-odd", "../roleAssignments/x?$filter=y", sharedGroupScope)
	res := scanSubscription(t, f)
	if len(f.definitionReads) != 0 {
		t.Errorf("definitions read by ID = %v, want none", f.definitionReads)
	}
	grant := findGrant(t, res.relationships(UnitRoleAssignments), "ra-odd")
	if _, judged := grant.Attributes["privileged"]; judged {
		t.Errorf("grant = %+v, want no privileged attribute", grant)
	}
}

// If the list of role definitions fails, none is read by its ID, because those
// reads would likely fail too.
func TestNoReadsByIDWhenTheListFails(t *testing.T) {
	f := newFakeAzure(t)
	addSharedTeamRole(t, f)
	f.fail("arm:/subscriptions/"+testSubscription+
		"/providers/Microsoft.Authorization/roleDefinitions", http.StatusForbidden)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusPartial {
		t.Errorf("role_assignments = %+v, want partial", got)
	}
	if len(f.definitionReads) != 0 {
		t.Errorf("definitions read by ID = %v, want none", f.definitionReads)
	}
}

func TestCustomRoleOnAnAccessPolicyVaultGivesNoAccess(t *testing.T) {
	f := newFakeAzure(t)
	vault := "/subscriptions/" + testSubscription +
		"/resourceGroups/billing/providers/Microsoft.KeyVault/vaults/billing-kv"
	addDefinition(f, `{
		"name": "77777777-0000-0000-0000-000000000002",
		"properties": {"roleName": "Reader Plus", "type": "CustomRole",
			"permissions": [{"dataActions": ["*"]}]}
	}`)
	addRoleAssignment(t, f, "ra-reader-plus", "77777777-0000-0000-0000-000000000002", vault)
	grant := findGrant(t, scanSubscription(t, f).relationships(UnitRoleAssignments),
		"ra-reader-plus")
	if grant.Access != nil || grant.Attributes["privileged"] != false {
		t.Errorf("custom role grant on an access-policy vault = %+v, want no access, "+
			"not privileged", grant)
	}
}

func TestCustomKeyVaultRoleOnAVaultOfUnknownModelIsWarned(t *testing.T) {
	f := newFakeAzure(t)
	addDefinition(f, `{
		"name": "77777777-0000-0000-0000-000000000004",
		"properties": {"roleName": "Signer", "type": "CustomRole",
			"permissions": [{"dataActions": ["Microsoft.KeyVault/vaults/keys/sign/action"]}]}
	}`)
	addRoleAssignment(t, f, "ra-signer", "77777777-0000-0000-0000-000000000004",
		sharedGroupScope+"/providers/Microsoft.KeyVault/vaults/new-kv")
	res := scanSubscription(t, f)
	var warned []record.Warning
	for _, w := range res.warnings() {
		if w.Code == "vault_access_model_unknown" {
			warned = append(warned, w)
		}
	}
	if len(warned) != 1 || warned[0].Count != 1 || !strings.Contains(warned[0].Message, "ra-signer") {
		t.Errorf("warnings = %+v, want one counting ra-signer", warned)
	}
	grant := findGrant(t, res.relationships(UnitRoleAssignments), "ra-signer")
	if grant.Access != nil {
		t.Errorf("ra-signer access = %v, want none on a vault of unknown model", grant.Access)
	}
}

// Every assignment was read, so the unit stays complete. A built-in Key Vault
// role still gives access, because it is known by its ID.
func TestAssignmentOfAnUnknownRoleIsNotJudged(t *testing.T) {
	f := newFakeAzure(t)
	// Key Vault Secrets Officer, a built-in role.
	addRoleAssignment(t, f, "ra-unlisted", "b86a8fe4-44ce-4948-aee5-eccb2c155cd7",
		sharedGroupScope)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusComplete {
		t.Errorf("role_assignments = %+v, want complete", got)
	}
	grant := findGrant(t, res.relationships(UnitRoleAssignments), "ra-unlisted")
	if _, judged := grant.Attributes["privileged"]; judged ||
		!slices.Equal(grant.Access, []record.EntryClass{record.ClassSecret, record.ClassCertificate}) {
		t.Errorf("unlisted role grant = %+v, want no privileged attribute and secret access", grant)
	}
	var warned []record.Warning
	for _, w := range res.warnings() {
		if w.Code == "role_definition_unknown" {
			warned = append(warned, w)
		}
	}
	if len(warned) != 1 || warned[0].Unit != unit(UnitRoleAssignments) || warned[0].Count != 1 ||
		!strings.Contains(warned[0].Message, "ra-unlisted") {
		t.Errorf("warnings = %+v, want one on role_assignments naming ra-unlisted", warned)
	}
}

func TestInheritedAssignmentOfAnUnknownRoleIsWarned(t *testing.T) {
	f := newFakeAzure(t)
	addRoleAssignment(t, f, "ra-mg-unlisted", "77777777-0000-0000-0000-000000000003",
		"/providers/Microsoft.Management/managementGroups/root")
	res := scanSubscription(t, f)
	grant := findGrant(t, res.relationships(UnitInheritedRoleAssignments), "ra-mg-unlisted")
	if _, judged := grant.Attributes["privileged"]; judged {
		t.Errorf("unlisted inherited grant = %+v, want no privileged attribute", grant)
	}
	var units []record.Unit
	for _, w := range res.warnings() {
		if w.Code == "role_definition_unknown" {
			units = append(units, w.Unit)
		}
	}
	if !slices.Equal(units, []record.Unit{inheritedUnit}) {
		t.Errorf("role_definition_unknown warnings on %v, want one on %s", units, inheritedUnit)
	}
}

// When the role definitions are refused, the privilege of every grant is
// unknown, not false.
func TestRefusedDefinitionsLeavePrivilegeUnknown(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:/subscriptions/"+testSubscription+
		"/providers/Microsoft.Authorization/roleDefinitions", http.StatusForbidden)
	res := scanSubscription(t, f)
	grants := append(res.relationships(UnitRoleAssignments),
		res.relationships(UnitInheritedRoleAssignments)...)
	if len(grants) == 0 {
		t.Fatal("no role assignment was recorded")
	}
	for _, grant := range grants {
		if value, judged := grant.Attributes["privileged"]; judged {
			t.Errorf("grant %s has privileged %v, want it unknown", grant.Key, value)
		}
	}
}

func findGrant(t *testing.T, grants []record.Relationship, name string) record.Relationship {
	t.Helper()
	for _, grant := range grants {
		if strings.HasSuffix(grant.Key, "/"+name) {
			return grant
		}
	}
	t.Fatalf("no grant %s among %d", name, len(grants))
	return record.Relationship{}
}
