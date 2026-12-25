package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

const roleAssignmentsPath = "/subscriptions/" + testSubscription +
	"/providers/Microsoft.Authorization/roleAssignments"

func TestRoleAssignmentsBecomeGrants(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusComplete {
		t.Fatalf("role_assignments = %+v, want complete", got)
	}
	grants := map[string]record.Relationship{}
	for _, grant := range res.relationships(UnitRoleAssignments) {
		grants[grant.Key] = grant
	}
	sub := "/subscriptions/" + testSubscription
	key := func(scope, name string) string {
		return namespaceRoleAssignment + ":" + scope +
			"/providers/microsoft.authorization/roleassignments/" + name
	}
	tests := []struct {
		key, from, to, role string
		privileged          bool
	}{
		{
			key(sub+"/resourcegroups/billing", "ra-owner-rg"),
			"cccccccc-0000-0000-0000-000000000001", sub + "/resourcegroups/billing", "Owner", true,
		},
		{key(sub, "ra-group-reader"), "cccccccc-0000-0000-0000-000000000002", sub, "Reader", false},
		{
			key(sub+"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv",
				"ra-vault-admin"),
			"cccccccc-0000-0000-0000-000000000005",
			sub + "/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv",
			"Key Vault Administrator", true,
		},
		// A read-only custom role is not privileged, whatever it is called.
		{
			key(sub, "ra-custom"), "cccccccc-0000-0000-0000-000000000006", sub,
			"Report Administrator", false,
		},
		{
			key(sub+"/resourcegroups/shared", "ra-secrets-user-rg"),
			"cccccccc-0000-0000-0000-000000000007", sub + "/resourcegroups/shared",
			"Key Vault Secrets User", false,
		},
	}
	if len(grants) != len(tests) {
		t.Errorf("grants = %d, want %d: a person's and an inherited assignment are left out",
			len(grants), len(tests))
	}
	for _, tt := range tests {
		grant, ok := grants[tt.key]
		if !ok {
			t.Errorf("no grant %s", tt.key)
			continue
		}
		role, _ := grant.Attributes["grant"].(map[string]any)
		name, _ := role["display_name"].(string)
		if grant.Rel != record.RelHasPermission ||
			grant.From.Key != "entra-object:"+testTenant+"/"+tt.from ||
			grant.To.Key != "azure-resource:"+tt.to || grant.To.RefKind != record.RefResource ||
			name != tt.role || role["ref_kind"] != string(record.RefDefinition) ||
			grant.Attributes["grant_kind"] != "role" ||
			grant.Attributes["privileged"] != tt.privileged {
			t.Errorf("%s = %+v", tt.key, grant)
		}
	}
}

// Both must use the same resource key, so that the grant links to the vault.
func TestVaultRoleAssignmentNamesTheVaultsKey(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	entry := res.entries()["db-password/azure.key_vault_secret"]
	for _, grant := range res.relationships(UnitRoleAssignments) {
		if grant.To.Key == entry.Store.Key {
			return
		}
	}
	t.Errorf("no role assignment points at the vault %s", entry.Store.Key)
}

func TestPrivilegedRoles(t *testing.T) {
	for role, want := range map[string]bool{
		"Owner": true, "Contributor": true, "User Access Administrator": true,
		"Key Vault Administrator": true, "Role Based Access Control Administrator": true,
		"Reader": false, "Key Vault Reader": false, "Virtual Machine Administrator Login": false,
		"Storage Blob Data Contributor": false, "": false,
	} {
		if got := privilegedRole(role); got != want {
			t.Errorf("privilegedRole(%q) = %v, want %v", role, got, want)
		}
	}
}

func TestRefusedRoleAssignmentsArePredictedAndSkipped(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:"+roleAssignmentsPath, http.StatusForbidden)
	predictions, err := testConnector(f).Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: f.client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, prediction := range predictions {
		if prediction.Unit == unit(UnitRoleAssignments) && prediction.Access != sdk.AccessInsufficient {
			t.Errorf("role_assignments predicted %+v, want insufficient", prediction)
		}
		if prediction.Unit == unit(UnitVaults) && prediction.Access != sdk.AccessSufficient {
			t.Errorf("vaults predicted %+v, want sufficient", prediction)
		}
	}
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitRoleAssignments); got.Status == record.StatusComplete {
		t.Errorf("role_assignments = %+v, want incomplete", got)
	}
	if got := res.coverage(t, UnitVaults); got.Status != record.StatusComplete {
		t.Errorf("vaults = %+v, want complete", got)
	}
}

// shareInheritedAssignment makes the empty subscription inherit the same
// management group assignment as the test subscription.
func shareInheritedAssignment(t *testing.T, f *fakeAzure) {
	t.Helper()
	base := "/providers/Microsoft.Authorization/"
	query := "?api-version=" + authorizationAPIVersion
	from := "/subscriptions/" + testSubscription + base
	to := "/subscriptions/" + emptySubscription + base
	var shared []json.RawMessage
	for _, page := range f.fixture.ARM[from+"roleAssignments"+query] {
		for _, raw := range page {
			if strings.Contains(string(raw), "managementGroups/root") {
				shared = append(shared, raw)
			}
		}
	}
	if len(shared) != 1 {
		t.Fatalf("the fixture has %d management group assignments, want 1", len(shared))
	}
	f.fixture.ARM[to+"roleAssignments"+query] = [][]json.RawMessage{shared}
	f.fixture.ARM[to+"roleDefinitions"+query] = f.fixture.ARM[from+"roleDefinitions"+query]
}

func TestInheritedAssignmentsAreRecordedOnce(t *testing.T) {
	f := newFakeAzure(t)
	shareInheritedAssignment(t, f)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitInheritedRoleAssignments); got.Status != record.StatusComplete {
		t.Fatalf("inherited_role_assignments = %+v, want complete", got)
	}
	grants := res.relationships(UnitInheritedRoleAssignments)
	if len(grants) != 1 {
		t.Fatalf("inherited grants = %+v, want one", grants)
	}
	grant := grants[0]
	role, _ := grant.Attributes["grant"].(map[string]any)
	if grant.Key != namespaceRoleAssignment+":/providers/microsoft.management/managementgroups/"+
		"root/providers/microsoft.authorization/roleassignments/ra-inherited" ||
		grant.From.Key != "entra-object:"+testTenant+"/cccccccc-0000-0000-0000-000000000004" ||
		grant.To.Key != "azure-resource:/providers/microsoft.management/managementgroups/root" ||
		role["display_name"] != "Owner" || grant.Attributes["privileged"] != true {
		t.Errorf("inherited grant = %+v", grant)
	}
	for _, line := range res.lines {
		rel, ok := line.(record.Relationship)
		if ok && rel.Key == grant.Key && rel.Unit != inheritedUnit {
			t.Errorf("the inherited assignment was also recorded in %s", rel.Unit)
		}
	}
}

// The subscription may inherit assignments that no other one shows.
func TestInheritedAssignmentsArePartialWhenASubscriptionFails(t *testing.T) {
	f := newFakeAzure(t)
	shareInheritedAssignment(t, f)
	f.fail("arm:/subscriptions/"+emptySubscription+
		"/providers/Microsoft.Authorization/roleDefinitions", http.StatusInternalServerError)
	res := scanSubscription(t, f)
	got := res.coverage(t, UnitInheritedRoleAssignments)
	grants := res.relationships(UnitInheritedRoleAssignments)
	if got.Status != record.StatusPartial || len(grants) != 1 {
		t.Errorf("inherited_role_assignments = %+v, want partial with the grant it read", got)
	}
}

func TestRoleAssignmentsKeepWhatWasReadBeforeAFailure(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-page:"+roleAssignmentsPath, http.StatusInternalServerError)
	res := scanSubscription(t, f)
	got := res.coverage(t, UnitRoleAssignments)
	if got.Status != record.StatusPartial || len(res.relationships(UnitRoleAssignments)) == 0 {
		t.Errorf("role_assignments = %+v with %d grants, want partial with the first page",
			got, len(res.relationships(UnitRoleAssignments)))
	}
}

func TestInheritedAssignmentsFailWithoutTheSubscriptions(t *testing.T) {
	f := newFakeAzure(t)
	f.foreignSubscriptionNext = true
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitInheritedRoleAssignments); got.Status != record.StatusFailed {
		t.Errorf("inherited_role_assignments = %+v, want failed", got)
	}
}

// The other subscription's list was read, so the unit is partial, not skipped.
func TestInheritedAssignmentsArePartialWhenOneListIsRefused(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:/subscriptions/"+testSubscription+
		"/providers/Microsoft.Authorization/roleDefinitions", http.StatusForbidden)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitInheritedRoleAssignments); got.Status != record.StatusPartial {
		t.Errorf("inherited_role_assignments = %+v, want partial", got)
	}
}

func TestEntriesWarnWhenTheirInheritedScopesAreUnread(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:"+roleAssignmentsPath, http.StatusForbidden)
	res := scanSubscription(t, f)
	warned := map[record.Unit]int{}
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "inherited_scopes_unread" {
			warned[w.Unit]++
		}
	}
	for _, unitID := range []string{UnitSecrets, UnitKeys, UnitCertificates} {
		if n := warned[inVault(unitID, "shared-kv")]; n != 1 {
			t.Errorf("%s: %d inherited_scopes_unread warnings, want 1", unitID, n)
		}
		if got := res.coverageOf(t, inVault(unitID, "shared-kv")); got.Status !=
			record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unitID, got)
		}
	}
	checkUnreadFlags(t, res)
}

// A list that fails after its first page flags every RBAC entry, but the units
// stay complete.
func TestEntriesAreFlaggedWhenAssignmentsFailAfterAPage(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-page:"+roleAssignmentsPath, http.StatusInternalServerError)
	res := scanSubscription(t, f)
	checkUnreadFlags(t, res)
	for _, unitID := range []string{UnitSecrets, UnitKeys, UnitCertificates} {
		if got := res.coverageOf(t, inVault(unitID, "shared-kv")); got.Status !=
			record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unitID, got)
		}
	}
}

func TestEntriesAreNotFlaggedWhenAssignmentsAreRead(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	for _, entry := range res.entries() {
		if entry.InheritedAccessUnread || entry.EarlierAccessScopes != nil {
			t.Errorf("%s = %+v, want its inherited access read", entry.Key, entry)
		}
	}
}

// checkUnreadFlags checks that every entry of an Azure RBAC vault, and no other
// entry, says its inherited access was not read. No entry has earlier scopes,
// because only ingestion adds them.
func checkUnreadFlags(t *testing.T, res scanResult) {
	t.Helper()
	var rbac int
	for _, entry := range res.entries() {
		inRBACVault := entry.Attributes["vault"] == "shared-kv"
		if entry.InheritedAccessUnread != inRBACVault || entry.EarlierAccessScopes != nil {
			t.Errorf("%s = %+v, want unread %v and no earlier scopes",
				entry.Key, entry, inRBACVault)
		}
		if inRBACVault {
			rbac++
		}
	}
	if rbac == 0 {
		t.Fatal("no entry of the RBAC vault shared-kv was recorded")
	}
}

// The subscriptions are listed, but their unit is not reported.
func TestInheritedAssignmentsScanOnTheirOwn(t *testing.T) {
	f := newFakeAzure(t)
	shareInheritedAssignment(t, f)
	res := scanScoped(t, f, testConfig(), []record.Unit{inheritedUnit})
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if got := res.coverage(t, UnitInheritedRoleAssignments); got.Status != record.StatusComplete {
		t.Errorf("inherited_role_assignments = %+v, want complete", got)
	}
	grants := res.relationships(UnitInheritedRoleAssignments)
	if len(grants) != 1 ||
		grants[0].To.Key != "azure-resource:/providers/microsoft.management/managementgroups/root" ||
		grants[0].From.Key != "entra-object:"+testTenant+"/cccccccc-0000-0000-0000-000000000004" {
		t.Errorf("inherited grants = %+v, want the one Owner grant on the root group", grants)
	}
	if units := res.coveredUnits(t); !slices.Equal(units, []record.Unit{inheritedUnit}) {
		t.Errorf("covered = %v, want only the inherited unit", units)
	}
}

func TestInheritedAssignmentsArePredictedFromEverySubscription(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:/subscriptions/"+emptySubscription+
		"/providers/Microsoft.Authorization/roleAssignments", http.StatusForbidden)
	predictions, err := testConnector(f).Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: f.client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var inherited []sdk.Prediction
	for _, prediction := range predictions {
		if prediction.Unit == inheritedUnit {
			inherited = append(inherited, prediction)
		}
	}
	if len(inherited) != 1 || inherited[0].Access != sdk.AccessInsufficient {
		t.Errorf("inherited_role_assignments predictions = %+v, want one, insufficient", inherited)
	}
}

// If only the role definitions are refused, the assignments are still read, so
// no entry is flagged as having unread inherited access.
func TestAssignmentsAreReadWithoutTheirDefinitions(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm:/subscriptions/"+testSubscription+
		"/providers/Microsoft.Authorization/roleDefinitions", http.StatusForbidden)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusPartial {
		t.Errorf("role_assignments = %+v, want partial", got)
	}
	grants := res.relationships(UnitRoleAssignments)
	if len(grants) == 0 {
		t.Fatal("no role assignment was recorded")
	}
	for _, grant := range grants {
		if role, _ := grant.Attributes["grant"].(map[string]any); role["display_name"] != nil {
			t.Errorf("grant %s names role %v, want it unnamed", grant.Key, role["display_name"])
		}
	}
	// Without definitions, any other role may give access, so the Azure RBAC
	// vault's entries have no scopes. The access policy vault is not affected.
	for _, entry := range res.entries() {
		inRBACVault := entry.Attributes["vault"] == "shared-kv"
		if inRBACVault && (entry.AccessScopes != nil || entry.InheritedAccessUnread) {
			t.Errorf("%s = %+v, want no access scopes and no unread flag", entry.Key, entry)
		}
		if !inRBACVault && !slices.Equal(entry.AccessScopes, []string{entry.Store.Key}) {
			t.Errorf("%s scopes = %v, want its vault %s", entry.Key, entry.AccessScopes,
				entry.Store.Key)
		}
	}
	if strings.Contains(res.raw, "inherited_scopes_unread") {
		t.Error("entries were warned although their scopes were read")
	}
}

func TestInheritedOnlyScanWarnsAboutUnlistedSubscriptions(t *testing.T) {
	f := newFakeAzure(t)
	config := testConfig()
	config[configSubscriptions] = emptySubscription + ",66666666-6666-6666-6666-666666666666"
	var out bytes.Buffer
	_, err := discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(f), Config: config, HTTP: f.client(),
		Out: &out, Version: "test", Scope: []record.Unit{inheritedUnit},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	warning := `"code":"subscription_not_listed","unit":"inherited_role_assignments/tenant"`
	if !strings.Contains(out.String(), warning) {
		t.Errorf("no subscription_not_listed warning on the inherited unit:\n%s", out.String())
	}
}

// A Global Administrator with elevated access is assigned at "/". That is the
// same in every tenant, so the key uses the tenant instead.
func TestRootScopeAssignmentIsKeyedAsTheTenant(t *testing.T) {
	f := newFakeAzure(t)
	page := "/subscriptions/" + testSubscription +
		"/providers/Microsoft.Authorization/roleAssignments?api-version=" + authorizationAPIVersion
	// The fixture has the Owner role's definition, so the entries list their
	// scopes.
	owner := "/providers/Microsoft.Authorization/roleDefinitions/" +
		"8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	root := json.RawMessage(`{
		"id": "/providers/Microsoft.Authorization/roleAssignments/ra-root",
		"name": "ra-root",
		"properties": {
			"principalId": "cccccccc-0000-0000-0000-000000000009",
			"principalType": "ServicePrincipal",
			"roleDefinitionId": "` + owner + `",
			"scope": "/"
		}
	}`)
	f.fixture.ARM[page][0] = append(f.fixture.ARM[page][0], root)
	res := scanSubscription(t, f)
	for _, unitID := range []string{UnitInheritedRoleAssignments, UnitSecrets} {
		if got := res.coverageOf(t, vaultOrSub(unitID, "shared-kv")); got.Status !=
			record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unitID, got)
		}
	}
	tenantKey := "azure-resource:/tenants/" + testTenant
	var grant *record.Relationship
	for _, rel := range res.relationships(UnitInheritedRoleAssignments) {
		if strings.HasSuffix(rel.Key, "/ra-root") {
			grant = &rel
		}
	}
	if grant == nil || grant.To.Key != tenantKey || grant.To.DisplayName != "root scope" {
		t.Errorf("root grant = %+v, want it on %s named root scope", grant, tenantKey)
	}
	scopes := res.entries()["legacy-secret/azure.key_vault_secret"].AccessScopes
	if !slices.Contains(scopes, tenantKey) {
		t.Errorf("legacy-secret scopes = %v, want %s", scopes, tenantKey)
	}
}

// The record checks refuse the vault and the scan stops. The units it did not
// reach must be reported as failed.
func TestStoppedScanCoversEveryListedSubscription(t *testing.T) {
	f := newFakeAzure(t)
	f.fixture.Vaults = append(f.fixture.Vaults, json.RawMessage(`{
		"id": "", "name": "no-id-kv",
		"properties": {"tenantId": "`+testTenant+`", "accessPolicies": [{
			"tenantId": "`+testTenant+`", "objectId": "aaaaaaaa-0000-0000-0000-000000000004",
			"permissions": {"secrets": ["list"]}}]}
	}`))
	res := scanSubscription(t, f)
	if res.err == nil {
		t.Fatal("the scan did not stop on a refused record")
	}
	covered := coverageOnce(t, res)
	for _, unit := range announcedUnits("billing-kv", "no-id-kv", "shared-kv") {
		got, ok := covered[unit]
		if !ok {
			t.Errorf("%s has no coverage", unit)
			continue
		}
		if strings.HasSuffix(string(unit), emptySubscription) && got.Reason != "connector_error" {
			t.Errorf("%s = %+v, want failed with connector_error", unit, got)
		}
	}
}

// announcedUnits returns the subscription and vault units that a scan of the
// fixture announces. All vaults are in the test subscription.
func announcedUnits(vaults ...string) []record.Unit {
	var units []record.Unit
	for _, step := range unitPlan {
		if step.contents != nil {
			for _, name := range vaults {
				units = append(units, inVault(step.id, name))
			}
			continue
		}
		for _, subscription := range []string{testSubscription, emptySubscription} {
			units = append(units, instanceOf(step.id, subscription))
		}
	}
	return units
}

var unscopedAssignment = json.RawMessage(`{
	"id": "/providers/Microsoft.Authorization/roleAssignments/ra-unscoped",
	"name": "ra-unscoped",
	"properties": {"principalId": "cccccccc-0000-0000-0000-000000000009",
		"principalType": "ServicePrincipal", "scope": ""}
}`)

func TestOnlyAnUnscopedAssignmentLeavesTheUnitPartial(t *testing.T) {
	f := newFakeAzure(t)
	page := roleAssignmentsPath + "?api-version=" + authorizationAPIVersion
	f.fixture.ARM[page] = [][]json.RawMessage{{unscopedAssignment}}
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitRoleAssignments); got.Status != record.StatusPartial {
		t.Errorf("role_assignments = %+v, want partial", got)
	}
}

// An assignment without a scope must not be taken as the root or as inherited.
// Only that assignment is left out, and the scan goes on.
func TestUnscopedAssignmentIsRefusedAlone(t *testing.T) {
	f := newFakeAzure(t)
	page := roleAssignmentsPath + "?api-version=" + authorizationAPIVersion
	f.fixture.ARM[page][0] = append(f.fixture.ARM[page][0], unscopedAssignment)
	res := scanSubscription(t, f)
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "/tenants/") {
		t.Error("an assignment with no scope was read as the root scope")
	}
	for _, line := range res.lines {
		if rel, ok := line.(record.Relationship); ok && strings.HasSuffix(rel.Key, "ra-unscoped") {
			t.Errorf("an assignment with no scope was recorded: %+v", rel)
		}
	}
	secret, ok := res.entries()["legacy-secret/azure.key_vault_secret"]
	if !ok || slices.Contains(secret.AccessScopes, namespaceResource+":") ||
		!hasManagementGroup(secret.AccessScopes) || !secret.InheritedAccessUnread {
		t.Errorf("legacy-secret = %+v, want valid scopes with the management group, "+
			"flagged unread", secret)
	}
	var warned []record.Warning
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "role_assignment_unscoped" {
			warned = append(warned, w)
		}
	}
	if len(warned) != 1 || warned[0].Unit != unit(UnitRoleAssignments) ||
		!strings.Contains(warned[0].Message, "ra-unscoped") {
		t.Errorf("warnings = %+v, want one on role_assignments naming ra-unscoped", warned)
	}
	// The assignment may reach the RBAC entries from a scope they do not list.
	scopesWarned := false
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "inherited_scopes_unread" &&
			w.Unit == inVault(UnitSecrets, "shared-kv") {
			scopesWarned = true
		}
	}
	if !scopesWarned {
		t.Error("secrets has no inherited_scopes_unread warning")
	}
	for covered, got := range coverageOnce(t, res) {
		want := record.StatusComplete
		if covered == unit(UnitRoleAssignments) || covered == inheritedUnit {
			want = record.StatusPartial
		}
		if got.Status != want {
			t.Errorf("%s = %+v, want %s", covered, got, want)
		}
	}
	alone := scanScoped(t, f, testConfig(), []record.Unit{inheritedUnit})
	if got := alone.coverage(t, UnitInheritedRoleAssignments); got.Status == record.StatusComplete {
		t.Errorf("inherited_role_assignments scanned alone = %+v, want it incomplete", got)
	}
}

// The order in which Azure lists assignments must not change an entry.
func TestInheritedScopesAreSorted(t *testing.T) {
	f := newFakeAzure(t)
	page := "/subscriptions/" + testSubscription +
		"/providers/Microsoft.Authorization/roleAssignments?api-version=" + authorizationAPIVersion
	root := json.RawMessage(`{
		"id": "/providers/Microsoft.Authorization/roleAssignments/ra-root",
		"name": "ra-root",
		"properties": {"principalId": "cccccccc-0000-0000-0000-000000000009",
			"principalType": "ServicePrincipal", "scope": "/",
			"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/` +
		`8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}
	}`)
	f.fixture.ARM[page][0] = append([]json.RawMessage{root}, f.fixture.ARM[page][0]...)
	scopes := scanSubscription(t, f).entries()["legacy-secret/azure.key_vault_secret"].AccessScopes
	want := []string{
		"azure-resource:/providers/microsoft.management/managementgroups/root",
		"azure-resource:/tenants/" + testTenant,
	}
	if len(scopes) < 2 || !slices.Equal(scopes[len(scopes)-2:], want) {
		t.Errorf("legacy-secret scopes = %v, want them to end with %v", scopes, want)
	}
}

// coverageOnce returns the coverage of each unit, and fails if a unit has more
// than one line.
func coverageOnce(t *testing.T, res scanResult) map[record.Unit]record.Assertion {
	t.Helper()
	trailer, ok := res.lines[len(res.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	covered := map[record.Unit]record.Assertion{}
	for _, assertion := range trailer.Coverage {
		if _, seen := covered[assertion.Unit]; seen {
			t.Errorf("%s has more than one coverage line", assertion.Unit)
		}
		covered[assertion.Unit] = assertion
	}
	return covered
}

func TestAnnouncedUnitsAreCoveredOnce(t *testing.T) {
	covered := coverageOnce(t, scanSubscription(t, newFakeAzure(t)))
	for _, unit := range announcedUnits("billing-kv", "shared-kv") {
		if _, ok := covered[unit]; !ok {
			t.Errorf("%s has no coverage", unit)
		}
	}
}

func TestScopeRef(t *testing.T) {
	s := &scan{settings: settings{tenant: testTenant}}
	tenant := "azure-resource:/tenants/" + testTenant
	tests := []struct{ scope, key, name string }{
		{"/", tenant, "root scope"},
		{"//", tenant, "root scope"},
		{"/Subscriptions/ABC/", "azure-resource:/subscriptions/abc", "ABC"},
		{
			"/providers/Microsoft.Management/managementGroups/mg1",
			"azure-resource:/providers/microsoft.management/managementgroups/mg1", "mg1",
		},
		{"", "azure-resource:", "."},
	}
	for _, tt := range tests {
		got := s.scopeRef(tt.scope)
		if got.Key != tt.key || got.DisplayName != tt.name || got.RefKind != record.RefResource {
			t.Errorf("scopeRef(%q) = %+v, want key %s named %s", tt.scope, got, tt.key, tt.name)
		}
	}
}
