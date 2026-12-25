package azure

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// subscriptionScope is the test subscription's scope, lower-cased as
// rolesIgnored expects.
const subscriptionScope = "/subscriptions/" + testSubscription

// directScan returns a scan that emits nothing, to call one step at a time.
func directScan(t *testing.T, f *fakeAzure) *scan {
	t.Helper()
	s, err := testConnector(f).newScan(t.Context(),
		sdk.Request{Config: testConfig(), HTTP: f.client()}, nil)
	if err != nil {
		t.Fatalf("start a scan: %v", err)
	}
	s.use(testSubscription)
	return s
}

// In the fixture, billing-kv uses access policies and shared-kv uses Azure
// RBAC. A vault that the list does not hold also ignores roles, because its
// access model is unknown.
func TestRolesIgnoredFollowsTheVaultsAccessModel(t *testing.T) {
	const (
		policyVault = subscriptionScope +
			"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv"
		rbacVault = subscriptionScope +
			"/resourcegroups/shared/providers/microsoft.keyvault/vaults/shared-kv"
	)
	tests := []struct {
		name, scope string
		ignored     bool
	}{
		{"subscription", subscriptionScope, false},
		{"resource group", subscriptionScope + "/resourcegroups/billing", false},
		{"management group", "/providers/microsoft.management/managementgroups/root", false},
		{"access-policy vault", policyVault, true},
		{"secret in an access-policy vault", policyVault + "/secrets/db-password", true},
		{"RBAC vault", rbacVault, false},
		{"secret in an RBAC vault", rbacVault + "/secrets/legacy-secret", false},
		{"unlisted vault named like an access-policy vault", policyVault + "2", true},
		{"unlisted vault named like an RBAC vault", rbacVault + "2", true},
		{
			"secret in an unlisted vault",
			subscriptionScope + "/resourcegroups/new/providers/microsoft.keyvault/vaults/new-kv" +
				"/secrets/s",
			true,
		},
	}
	s := directScan(t, newFakeAzure(t))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.rolesIgnored(tt.scope); got != tt.ignored {
				t.Errorf("rolesIgnored(%q) = %v, want %v", tt.scope, got, tt.ignored)
			}
		})
	}
}

// A vault without an ID must not match the scope of another vault.
func TestRolesIgnoredSkipsAVaultWithNoID(t *testing.T) {
	f := newFakeAzure(t)
	f.fixture.Vaults = append(f.fixture.Vaults, json.RawMessage(
		`{"id": "", "name": "no-id-kv", "properties": {"enableRbacAuthorization": true}}`))
	s := directScan(t, f)
	scope := subscriptionScope +
		"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv"
	if !s.rolesIgnored(scope) {
		t.Errorf("rolesIgnored(%q) = false, want true for the access-policy vault", scope)
	}
}

// The role is recorded without access and a warning counts it. The unit stays
// complete, which sdk.Emitter.Coverage allows. Other roles are not counted,
// because they give no access to entries.
func TestKeyVaultRoleOnAVaultOfUnknownModelIsWarned(t *testing.T) {
	const (
		vaultRole = "4633458b-17de-408a-b874-0445c86b69e6"
		otherRole = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
		unlisted  = subscriptionScope +
			"/resourceGroups/new/providers/Microsoft.KeyVault/vaults/new-kv"
		listed = subscriptionScope +
			"/resourceGroups/shared/providers/Microsoft.KeyVault/vaults/shared-kv"
	)
	// The fixture has one Key Vault role assignment on a vault. It also counts
	// when the vaults cannot be listed.
	tests := []struct {
		name, scope string
		listFails   bool
		count       int
	}{
		{"unlisted vault", unlisted, false, 1},
		{"secret in an unlisted vault", unlisted + "/secrets/s", false, 1},
		{"listed RBAC vault", listed, false, 0},
		{"vault list unreadable", listed, true, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAzure(t)
			if tt.listFails {
				f.fail("arm-vaults", http.StatusForbidden)
			}
			addRoleAssignment(t, f, "ra-kv", vaultRole, tt.scope)
			addRoleAssignment(t, f, "ra-other", otherRole, tt.scope)
			res := scanSubscription(t, f)
			var warned []record.Warning
			for _, line := range res.lines {
				if w, ok := line.(record.Warning); ok && w.Code == "vault_access_model_unknown" {
					warned = append(warned, w)
				}
			}
			if tt.count == 0 {
				if len(warned) != 0 {
					t.Errorf("warnings = %+v, want none", warned)
				}
				return
			}
			if len(warned) != 1 || warned[0].Unit != unit(UnitRoleAssignments) ||
				warned[0].Count != tt.count || !strings.Contains(warned[0].Message, "ra-") {
				t.Errorf("warnings = %+v, want one on role_assignments counting %d", warned,
					tt.count)
			}
			if !recordedWithoutAccess(res, "ra-kv") {
				t.Error("ra-kv was not recorded, or was recorded with entry access")
			}
			if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusComplete {
				t.Errorf("role_assignments = %+v, want complete", got)
			}
		})
	}
}

func addRoleAssignment(t *testing.T, f *fakeAzure, id, role, scope string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"id": "/providers/Microsoft.Authorization/roleAssignments/" + id,
		"properties": map[string]any{
			"principalId": "cccccccc-0000-0000-0000-000000000010", "scope": scope,
			"principalType":    "ServicePrincipal",
			"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/" + role,
		},
	})
	if err != nil {
		t.Fatalf("encode %s: %v", id, err)
	}
	page := roleAssignmentsPath + "?api-version=" + authorizationAPIVersion
	f.fixture.ARM[page][0] = append(f.fixture.ARM[page][0], raw)
}

func recordedWithoutAccess(res scanResult, id string) bool {
	for _, grant := range res.relationships(UnitRoleAssignments) {
		if strings.HasSuffix(grant.Key, id) {
			return len(grant.Access) == 0
		}
	}
	return false
}

func TestRolesIgnoredInEveryVaultWhenTheVaultsAreUnknown(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-vaults", http.StatusForbidden)
	s := directScan(t, f)
	tests := []struct {
		scope   string
		ignored bool
	}{
		{subscriptionScope, false},
		{subscriptionScope + "/resourcegroups/shared", false},
		{
			subscriptionScope + "/resourcegroups/shared/providers/microsoft.keyvault/vaults/shared-kv",
			true,
		},
		{
			subscriptionScope + "/resourcegroups/x/providers/microsoft.keyvault/vaults/any/keys/k",
			true,
		},
	}
	for _, tt := range tests {
		if got := s.rolesIgnored(tt.scope); got != tt.ignored {
			t.Errorf("rolesIgnored(%q) = %v, want %v", tt.scope, got, tt.ignored)
		}
	}
}

func TestAssignmentAccessFollowsRolesIgnored(t *testing.T) {
	const (
		vaultRole = "4633458b-17de-408a-b874-0445c86b69e6"
		otherRole = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
		group     = subscriptionScope + "/resourcegroups/shared"
	)
	s := directScan(t, newFakeAzure(t))
	secrets := []record.EntryClass{record.ClassSecret, record.ClassCertificate}
	tests := []struct {
		name, definition, scope string
		want                    []record.EntryClass
	}{
		{"Key Vault role on a group", vaultRole, group, secrets},
		{
			"Key Vault role on an RBAC vault", vaultRole,
			group + "/providers/microsoft.keyvault/vaults/shared-kv", secrets,
		},
		{"Key Vault role on an access-policy vault", vaultRole, subscriptionScope +
			"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv", nil},
		{"other role", otherRole, group, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := s.assignmentAccess(roleClasses(tt.definition, nil), tt.scope)
			if !slices.Equal(got, tt.want) {
				t.Errorf("assignmentAccess = %v, want %v", got, tt.want)
			}
		})
	}
	saved := slices.Clone(roleAccess[vaultRole])
	t.Cleanup(func() { roleAccess[vaultRole] = saved })
	got := s.assignmentAccess(roleClasses(vaultRole, nil), group)
	got[0] = record.ClassKey
	if !slices.Equal(roleAccess[vaultRole], saved) {
		t.Errorf("changing the returned access changed the role table to %v",
			roleAccess[vaultRole])
	}
}

func TestOnlyScopesOutsideSubscriptionsAreInherited(t *testing.T) {
	tests := []struct {
		scope string
		want  bool
	}{
		{"/", true},
		{"", false},
		{"/providers/Microsoft.Management/managementGroups/root", true},
		{subscriptionScope, false},
		{"/Subscriptions/" + testSubscription + "/resourceGroups/billing", false},
	}
	for _, tt := range tests {
		if got := inherited(tt.scope); got != tt.want {
			t.Errorf("inherited(%q) = %v, want %v", tt.scope, got, tt.want)
		}
	}
}

func addAssignments(t *testing.T, f *fakeAzure, scopes ...string) {
	t.Helper()
	page := roleAssignmentsPath + "?api-version=" + authorizationAPIVersion
	for i, scope := range scopes {
		raw, err := json.Marshal(map[string]any{
			"id": fmt.Sprintf("/providers/Microsoft.Authorization/roleAssignments/ra-added-%d", i),
			"properties": map[string]any{
				"principalId":   fmt.Sprintf("cccccccc-0000-0000-0000-%012d", i),
				"principalType": "ServicePrincipal", "scope": scope,
			},
		})
		if err != nil {
			t.Fatalf("encode an assignment at %s: %v", scope, err)
		}
		f.fixture.ARM[page][0] = append(f.fixture.ARM[page][0], raw)
	}
}

func TestInheritedScopesAreNormalisedAndDeduplicated(t *testing.T) {
	f := newFakeAzure(t)
	addAssignments(t, f,
		"/providers/Microsoft.Management/managementGroups/ROOT",
		"/providers/microsoft.management/managementgroups/root/",
		"/", "//",
		"/providers/Microsoft.Management/managementGroups/mg-a",
	)
	list := directScan(t, f).assignments()
	if list.err != nil {
		t.Fatalf("read the assignments: %v", list.err)
	}
	want := []string{
		"azure-resource:/providers/microsoft.management/managementgroups/mg-a",
		"azure-resource:/providers/microsoft.management/managementgroups/root",
		"azure-resource:/tenants/" + testTenant,
	}
	if !slices.Equal(list.inheritedScopes, want) {
		t.Errorf("inherited scopes = %v, want %v", list.inheritedScopes, want)
	}
}

func TestFailedAssignmentReadIsRetriedAtTheNextUnit(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:"+roleAssignmentsPath, http.StatusForbidden)
	s := directScan(t, f)
	if list := s.assignments(); list.err == nil || list.scopesErr == nil {
		t.Fatalf("assignments = %+v, want the refusal", list)
	}
	f.recover("arm:" + roleAssignmentsPath)
	if s.assignments().err == nil {
		t.Error("the failed read was tried again within its unit")
	}
	s.retryFailedAssignments()
	list := s.assignments()
	if list.err != nil || len(list.inheritedScopes) == 0 {
		t.Fatalf("assignments after the retry = %+v, want the list read", list)
	}
	f.fail("arm:"+roleAssignmentsPath, http.StatusForbidden)
	s.retryFailedAssignments()
	if kept := s.assignments(); kept.err != nil ||
		!slices.Equal(kept.inheritedScopes, list.inheritedScopes) {
		t.Errorf("assignments after a good read = %+v, want the good read kept", kept)
	}
}

// refuseFirst refuses the first read of the list at path with a 403. Later
// pages do not count as reads.
type refuseFirst struct {
	next  http.RoundTripper
	path  string
	reads atomic.Int32
}

func (r *refuseFirst) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != r.path || req.URL.Query().Has("$skiptoken") ||
		r.reads.Add(1) > 1 {
		return r.next.RoundTrip(req)
	}
	return &http.Response{
		StatusCode: http.StatusForbidden, Request: req,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   http.NoBody,
	}, nil
}

func refuseFirstRead(t *testing.T, f *fakeAzure, path string) *refuseFirst {
	t.Helper()
	client := f.client()
	transport := &refuseFirst{next: client.Transport, path: path}
	client.Transport = transport
	t.Cleanup(func() { client.Transport = transport.next })
	return transport
}

// addSharedKey adds one key to shared-kv.
func addSharedKey(f *fakeAzure) {
	kid := f.vaults["shared-kv"].URL + "/keys/rotated-key"
	f.fixture.Data["shared-kv"]["keys"] = [][]json.RawMessage{{json.RawMessage(
		`{"kid": "` + kid + `", "attributes": {"enabled": true}}`,
	)}}
	if f.fixture.Items["shared-kv"] == nil {
		f.fixture.Items["shared-kv"] = map[string]json.RawMessage{}
	}
	f.fixture.Items["shared-kv"]["keys/rotated-key"] = json.RawMessage(`{"key": {"kid": "` +
		kid + `/1", "kty": "EC", "crv": "P-256", "key_ops": ["sign"]}, "attributes": {}}`)
}

func hasManagementGroup(scopes []string) bool {
	return slices.ContainsFunc(scopes, func(s string) bool {
		return strings.Contains(s, "managementgroups")
	})
}

// Only the unit that failed to read warns. The next unit reads again.
func TestRefusedAssignmentReadWarnsOnlyItsUnit(t *testing.T) {
	f := newFakeAzure(t)
	addSharedKey(f)
	transport := refuseFirstRead(t, f, roleAssignmentsPath)
	res := scanSubscription(t, f)
	warned := map[record.Unit]int{}
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "inherited_scopes_unread" {
			warned[w.Unit]++
		}
	}
	if len(warned) != 1 || warned[inVault(UnitSecrets, "shared-kv")] != 1 {
		t.Errorf("inherited_scopes_unread warnings = %v, want one, on secrets", warned)
	}
	entries := res.entries()
	secret, ok := entries["legacy-secret/azure.key_vault_secret"]
	if !ok {
		t.Fatal("legacy-secret was not recorded")
	}
	if hasManagementGroup(secret.AccessScopes) || !secret.InheritedAccessUnread {
		t.Errorf("legacy-secret = %+v, want no scope read from the refused list, flagged unread",
			secret)
	}
	key, ok := entries["rotated-key/azure.key_vault_key"]
	if !ok {
		t.Fatal("rotated-key was not recorded")
	}
	if !hasManagementGroup(key.AccessScopes) || key.InheritedAccessUnread {
		t.Errorf("rotated-key = %+v, want the management group read on the retry, not flagged",
			key)
	}
	// The unit stays complete, because every entry was recorded and deletions
	// can be tracked. The warning and flag show the missing scopes.
	for _, unitID := range []string{UnitSecrets, UnitKeys, UnitRoleAssignments} {
		if got := res.coverageOf(t, vaultOrSub(unitID, "shared-kv")); got.Status !=
			record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unitID, got)
		}
	}
	if reads := transport.reads.Load(); reads != 2 {
		t.Errorf("the assignments were read %d times, want 2", reads)
	}
}

// With two Azure RBAC vaults, the secrets units share one read, and so do the
// key and certificate units.
func TestRefusedAssignmentListIsReadOncePerKind(t *testing.T) {
	f := newFakeAzure(t)
	addFirstRBACVault(f)
	f.fail("arm:"+roleAssignmentsPath, http.StatusForbidden)
	transport := refuseFirstRead(t, f, roleAssignmentsPath)
	scanSubscription(t, f)
	// secrets, keys, certificates, role_assignments and
	// inherited_role_assignments each read it once. One read for each vault
	// would give 8.
	if reads := transport.reads.Load(); reads != 5 {
		t.Errorf("the assignments were read %d times, want 5", reads)
	}
}
