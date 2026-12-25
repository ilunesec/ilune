package azure

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

const (
	sharedVaultScope = sharedGroupScope + "/providers/Microsoft.KeyVault/vaults/shared-kv"
	// unreadableRole is a custom role that the fake neither lists nor finds by
	// ID.
	unreadableRole = "66666666-0000-0000-0000-000000000001"
	// secretReaderRole and metadataRole are custom roles that can be read. Only
	// secretReaderRole reads secrets.
	secretReaderRole = "66666666-0000-0000-0000-000000000002"
	metadataRole     = "99999999-0000-0000-0000-000000000000"
	// cryptoUserRole is the built-in Key Vault Crypto User. The fixture does
	// not list it, but Ilune knows it by its ID.
	cryptoUserRole = "12338af0-0e69-4776-bea7-57ae8d297424"
)

func addSecretReaderRole(f *fakeAzure) {
	addDefinition(f, `{
		"id": "/subscriptions/`+testSubscription+
		`/providers/Microsoft.Authorization/roleDefinitions/`+secretReaderRole+`",
		"name": "`+secretReaderRole+`",
		"properties": {
			"roleName": "Secret Reader", "type": "CustomRole",
			"assignableScopes": ["/subscriptions/`+testSubscription+`"],
			"permissions": [{"actions": [],
				"dataActions": ["Microsoft.KeyVault/vaults/secrets/getSecret/action"]}]
		}
	}`)
}

func addPersonalAssignment(t *testing.T, f *fakeAzure, id, role, scope string) {
	t.Helper()
	addRoleAssignment(t, f, id, role, scope)
	page := roleAssignmentsPath + "?api-version=" + authorizationAPIVersion
	assignments := f.fixture.ARM[page][0]
	var assignment map[string]any
	if err := json.Unmarshal(assignments[len(assignments)-1], &assignment); err != nil {
		t.Fatalf("decode %s: %v", id, err)
	}
	assignment["properties"].(map[string]any)["principalType"] = "User"
	raw, err := json.Marshal(assignment)
	if err != nil {
		t.Fatalf("encode %s: %v", id, err)
	}
	assignments[len(assignments)-1] = raw
}

// An unread role may give access, so the entry has no access scopes. Showing
// some would leave out that role's holders.
func TestUnjudgedRoleLeavesEntryAccessNotWorkedOut(t *testing.T) {
	tests := []struct {
		name, role, scope string
		personal          bool
		notWorkedOut      bool
	}{
		{"unreadable role on the subscription", unreadableRole, subscriptionScope, false, true},
		{"unreadable role on the resource group", unreadableRole, sharedGroupScope, false, true},
		{"unreadable role on the vault", unreadableRole, sharedVaultScope, false, true},
		{
			"unreadable role on the entry", unreadableRole,
			sharedVaultScope + "/secrets/legacy-secret", false, true,
		},
		{
			"unreadable role on a management group", unreadableRole,
			"/providers/Microsoft.Management/managementGroups/team", false, true,
		},
		{
			"unreadable role on another entry", unreadableRole,
			sharedVaultScope + "/secrets/other-secret", false, false,
		},
		{
			"unreadable role on another resource group", unreadableRole,
			"/subscriptions/" + testSubscription + "/resourceGroups/billing", false, false,
		},
		{"unreadable role held by a person", unreadableRole, subscriptionScope, true, false},
		{"readable role reading secrets", secretReaderRole, subscriptionScope, false, false},
		{"readable role without entry access", metadataRole, subscriptionScope, false, false},
		{"built-in Key Vault role not listed", cryptoUserRole, subscriptionScope, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAzure(t)
			addSecretReaderRole(f)
			if tt.personal {
				addPersonalAssignment(t, f, "ra-test", tt.role, tt.scope)
			} else {
				addRoleAssignment(t, f, "ra-test", tt.role, tt.scope)
			}
			res := scanSubscription(t, f)
			entry := res.entries()["legacy-secret/azure.key_vault_secret"]
			if got := entry.AccessScopes == nil; got != tt.notWorkedOut {
				t.Errorf("legacy-secret scopes = %v, want none: %v", entry.AccessScopes,
					tt.notWorkedOut)
			}
			got := res.coverageOf(t, inVault(UnitSecrets, "shared-kv"))
			if got.Status != record.StatusComplete {
				t.Errorf("secrets = %+v, want complete", got)
			}
			checkUnjudgedWarning(t, res, tt.notWorkedOut)
			checkPolicyVaultScopes(t, res)
		})
	}
}

func checkUnjudgedWarning(t *testing.T, res scanResult, notWorkedOut bool) {
	t.Helper()
	var warned []record.Warning
	for _, w := range res.warnings() {
		if w.Code == "entry_access_unknown" {
			warned = append(warned, w)
		}
	}
	if !notWorkedOut {
		if len(warned) != 0 {
			t.Errorf("warnings = %+v, want no entry_access_unknown", warned)
		}
		return
	}
	if len(warned) != 1 || warned[0].Unit != inVault(UnitSecrets, "shared-kv") ||
		warned[0].Count != 1 ||
		!strings.Contains(warned[0].Message, "legacy-secret") {
		t.Errorf("warnings = %+v, want one on secrets counting legacy-secret", warned)
	}
}

func checkPolicyVaultScopes(t *testing.T, res scanResult) {
	t.Helper()
	for _, entry := range res.entries() {
		if entry.Attributes["vault"] == "shared-kv" {
			continue
		}
		if len(entry.AccessScopes) != 1 || entry.AccessScopes[0] != entry.Store.Key {
			t.Errorf("%s scopes = %v, want its vault %s", entry.Key, entry.AccessScopes,
				entry.Store.Key)
		}
	}
}

// The entry must not be flagged, because ingestion would then keep earlier
// scopes and show its access as known.
func TestUnjudgedRoleClearsTheUnreadFlag(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-page:"+roleAssignmentsPath, http.StatusInternalServerError)
	addRoleAssignment(t, f, "ra-test", unreadableRole, subscriptionScope)
	res := scanSubscription(t, f)
	entry := res.entries()["legacy-secret/azure.key_vault_secret"]
	if entry.AccessScopes != nil || entry.InheritedAccessUnread {
		t.Errorf("legacy-secret = %+v, want no access scopes and no unread flag", entry)
	}
}

func TestRoleReadByIDLeavesEntryAccessWorkedOut(t *testing.T) {
	f := newFakeAzure(t)
	addSharedTeamRole(t, f)
	entry := scanSubscription(t, f).entries()["legacy-secret/azure.key_vault_secret"]
	if entry.AccessScopes == nil {
		t.Errorf("legacy-secret = %+v, want its access scopes", entry)
	}
}
