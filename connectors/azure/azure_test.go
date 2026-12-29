package azure

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/conformance"
)

func testConnector(f *fakeAzure) *Connector {
	return &Connector{
		armBase:     f.arm.URL,
		vaultSuffix: "127.0.0.1",
		now:         func() time.Time { return time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC) },
		sleep:       func(context.Context, time.Duration) error { return nil },
	}
}

func testConfig() map[string]string {
	return map[string]string{configTenantID: testTenant}
}

func unit(unitID string) record.Unit {
	switch unitID {
	case UnitSubscriptions:
		return discoveryUnit
	case UnitInheritedRoleAssignments:
		return inheritedUnit
	default:
		return instanceOf(unitID, testSubscription)
	}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanSubscription(t *testing.T, f *fakeAzure) scanResult {
	t.Helper()
	return scanWith(t, f, testConfig())
}

func scanWith(t *testing.T, f *fakeAzure, config map[string]string) scanResult {
	t.Helper()
	return scanScoped(t, f, config, nil)
}

// scanScoped scans the units in scope, or every unit if scope is nil.
func scanScoped(
	t *testing.T, f *fakeAzure, config map[string]string, scope []record.Unit,
) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	_, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(f), Config: config, HTTP: f.client(),
		Out: &out, Version: "test", Scope: scope,
	})
	res.raw = out.String()
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line, err := record.Decode(scanner.Bytes())
		if err != nil {
			t.Fatalf("invalid stream line: %v\n%s", err, scanner.Text())
		}
		res.lines = append(res.lines, line)
	}
	return res
}

func inVault(unitID, vaultName string) record.Unit {
	return instanceOf(unitID, vaultName)
}

// vaultOrSub returns a unit of the test subscription, or of a fixture vault for
// kinds with one unit for each vault.
func vaultOrSub(unitID, vaultName string) record.Unit {
	if perVault(unitID) {
		return inVault(unitID, vaultName)
	}
	return unit(unitID)
}

func perVaultUnits() []record.Unit {
	var units []record.Unit
	for _, unitID := range []string{UnitSecrets, UnitKeys, UnitCertificates} {
		for _, name := range []string{"billing-kv", "shared-kv"} {
			units = append(units, inVault(unitID, name))
		}
	}
	return units
}

func (r scanResult) coverage(t *testing.T, unitID string) record.Assertion {
	t.Helper()
	return r.coverageOf(t, unit(unitID))
}

func (r scanResult) coverageOf(t *testing.T, want record.Unit) record.Assertion {
	t.Helper()
	assertion, ok := r.assertion(t, want)
	if !ok {
		t.Fatalf("no coverage assertion for %s", want)
	}
	return assertion
}

func (r scanResult) assertion(t *testing.T, want record.Unit) (record.Assertion, bool) {
	t.Helper()
	trailer, ok := r.lines[len(r.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	for _, assertion := range trailer.Coverage {
		if assertion.Unit == want {
			return assertion, true
		}
	}
	return record.Assertion{}, false
}

func (r scanResult) entries() map[string]record.SecretEntry {
	entries := map[string]record.SecretEntry{}
	for _, line := range r.lines {
		if entry, ok := line.(record.SecretEntry); ok {
			entries[entry.DisplayName+"/"+entry.Kind] = entry
		}
	}
	return entries
}

func (r scanResult) relationships(unitID string) []record.Relationship {
	var found []record.Relationship
	for _, line := range r.lines {
		if rel, ok := line.(record.Relationship); ok && rel.Unit == unit(unitID) {
			found = append(found, rel)
		}
	}
	return found
}

func TestConformance(t *testing.T) {
	// One fake serves every run. Vault entry keys hold the vault's host, and a new
	// fake would listen on new ports, so two runs would produce different keys.
	f := newFakeAzure(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(f), f.client()
		},
		Config: testConfig(),
	})
}

func TestScanRecordsEntriesAndGrants(t *testing.T) {
	f := newFakeAzure(t)
	res := scanSubscription(t, f)
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("a value or tag from the source reached the output")
	}
	for _, unit := range append(perVaultUnits(), unit(UnitVaults)) {
		if got := res.coverageOf(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	entries := res.entries()
	var names []string
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{
		"api-token/azure.key_vault_secret", "db-password/azure.key_vault_secret",
		"legacy-secret/azure.key_vault_secret", "signing-key/azure.key_vault_key",
		"tls-cert/azure.key_vault_certificate",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("entries = %v, want %v (managed items left out, both pages read)", names, want)
	}
	checkPassword(t, f, entries["db-password/azure.key_vault_secret"])
	if got := entries["api-token/azure.key_vault_secret"]; got.State != record.CredentialInactive ||
		got.Expiry != record.ExpiryNone {
		t.Errorf("api-token = %+v, want inactive and never expiring", got)
	}
	legacy := entries["legacy-secret/azure.key_vault_secret"]
	if got := legacy.State; got != record.CredentialStateUnknown {
		t.Errorf("legacy-secret state = %s, want unknown without an enabled flag", got)
	}
	cert := entries["tls-cert/azure.key_vault_certificate"]
	if cert.Attributes["thumbprint"] != "CSWKx5CZD-rSLAA9by1nvZXMw9o" ||
		cert.Expiry != "2026-07-01T00:00:00Z" {
		t.Errorf("tls-cert = %+v", cert)
	}
}

func checkPassword(t *testing.T, f *fakeAzure, got record.SecretEntry) {
	t.Helper()
	host := strings.TrimPrefix(f.vaults["billing-kv"].URL, "https://")
	wantStore := "azure-resource:/subscriptions/" + testSubscription +
		"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv"
	if got.Key != "azure-kv-secret:"+host+"/db-password" || got.Store.Key != wantStore ||
		got.Store.RefKind != record.RefResource || got.State != record.CredentialActive ||
		got.Expiry != "2027-01-01T00:00:00Z" ||
		got.Attributes["not_before"] != "2026-01-01T00:00:00Z" ||
		got.CreatedAt == nil || got.UpdatedAt == nil {
		t.Errorf("db-password = %+v", got)
	}
}

func TestAccessPoliciesBecomeGrants(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	grants := res.relationships(UnitVaults)
	if len(grants) != 2 {
		t.Fatalf("grants = %+v, want the two access policies of the non-RBAC vault", grants)
	}
	getter := grants[0]
	if getter.From.Key != "entra-object:22222222-2222-2222-2222-222222222222/"+
		"aaaaaaaa-0000-0000-0000-000000000001" || getter.Rel != record.RelHasPermission ||
		getter.Attributes["privileged"] != true ||
		!slices.Equal(toStrings(getter.Attributes["secret_permissions"]), []string{"get", "list"}) {
		t.Errorf("secret get grant = %+v", getter)
	}
	lister := grants[1]
	onBehalf, _ := lister.Attributes["on_behalf_of"].(map[string]any)
	if lister.Attributes["privileged"] != false ||
		onBehalf["key"] != "entra-app:bbbbbbbb-0000-0000-0000-000000000003" {
		t.Errorf("list-only grant = %+v", lister)
	}
}

// A vault can hold a policy for an object alone, and others for it acting
// through an application. Each is a grant of its own.
func TestCompoundIdentityPoliciesKeepTheirOwnKeys(t *testing.T) {
	f := newFakeAzure(t)
	var billing map[string]any
	if err := json.Unmarshal(f.fixture.Vaults[0], &billing); err != nil {
		t.Fatal(err)
	}
	properties, _ := billing["properties"].(map[string]any)
	policies, _ := properties["accessPolicies"].([]any)
	properties["accessPolicies"] = append(policies, map[string]any{
		"tenantId": testTenant, "objectId": "aaaaaaaa-0000-0000-0000-000000000002",
		"permissions": map[string]any{"secrets": []string{"get"}},
	}, map[string]any{
		"tenantId": testTenant, "objectId": "aaaaaaaa-0000-0000-0000-000000000002",
		"applicationId": "BBBBBBBB-0000-0000-0000-000000000004",
		"permissions":   map[string]any{"keys": []string{"sign"}},
	})
	raw, err := json.Marshal(billing)
	if err != nil {
		t.Fatal(err)
	}
	f.fixture.Vaults[0] = raw
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitVaults); got.Status != record.StatusComplete {
		t.Errorf("vaults = %+v, want complete", got)
	}
	base := namespaceAccessPolicy + ":/subscriptions/" + testSubscription +
		"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv/" +
		"aaaaaaaa-0000-0000-0000-000000000002"
	var keys []string
	for _, grant := range res.relationships(UnitVaults) {
		if strings.HasPrefix(grant.Key, base) {
			keys = append(keys, grant.Key)
		}
	}
	slices.Sort(keys)
	want := []string{
		base, base + "/bbbbbbbb-0000-0000-0000-000000000003",
		base + "/bbbbbbbb-0000-0000-0000-000000000004",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("policy keys = %v, want %v", keys, want)
	}
}

func toStrings(value any) []string {
	items, _ := value.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, _ := item.(string)
		out = append(out, text)
	}
	return out
}

func TestOneRefusedVaultLeavesOnlyItsUnitIncomplete(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("shared-kv/secrets", http.StatusForbidden)
	res := scanSubscription(t, f)
	got := res.coverageOf(t, inVault(UnitSecrets, "shared-kv"))
	if got.Status != record.StatusSkipped || got.Reason != "permission_missing" {
		t.Errorf("secrets of shared-kv = %+v, want skipped for lack of permission", got)
	}
	if _, ok := res.entries()["db-password/azure.key_vault_secret"]; !ok {
		t.Error("the readable vault's secrets are missing")
	}
	for _, unit := range perVaultUnits() {
		if unit == inVault(UnitSecrets, "shared-kv") {
			continue
		}
		if got := res.coverageOf(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete: only the refused vault's unit may suffer", unit, got)
		}
	}
	if got := res.coverage(t, UnitSubscriptions).Status; got != record.StatusComplete {
		t.Errorf("subscriptions = %s, want complete: every vault was listed", got)
	}
}

func TestEveryVaultRefusedSkipsEachVaultsUnit(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("billing-kv/keys", http.StatusForbidden)
	f.fail("shared-kv/keys", http.StatusForbidden)
	res := scanSubscription(t, f)
	for _, name := range []string{"billing-kv", "shared-kv"} {
		got := res.coverageOf(t, inVault(UnitKeys, name))
		if got.Status != record.StatusSkipped || got.Reason != "permission_missing" {
			t.Errorf("keys of %s = %+v, want skipped for lack of permission", name, got)
		}
	}
}

func TestRefusedSubscriptionListSkipsDiscovery(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm", http.StatusForbidden)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitSubscriptions); got.Status != record.StatusSkipped {
		t.Errorf("subscriptions = %+v, want skipped", got)
	}
	if len(res.entries()) != 0 {
		t.Errorf("entries = %v, want none without a subscription list", res.entries())
	}
}

// A vault unit that is missing from the run must not be taken to be a deleted
// vault.
func TestVaultListFailureLeavesDiscoveryPartial(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-vaults", http.StatusForbidden)
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitVaults); got.Status != record.StatusSkipped {
		t.Errorf("vaults = %+v, want skipped", got)
	}
	got := res.coverage(t, UnitSubscriptions)
	if got.Status != record.StatusPartial || got.Reason != "permission_missing" {
		t.Errorf("subscriptions = %+v, want partial for lack of permission", got)
	}
	for _, unit := range perVaultUnits() {
		if _, ok := res.assertion(t, unit); ok {
			t.Errorf("%s was asserted, though its vault was never listed", unit)
		}
	}
	var named []string
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "vaults_unlisted" {
			named = append(named, w.Message)
		}
	}
	if len(named) != 1 || !strings.Contains(named[0], testSubscription) {
		t.Errorf("vaults_unlisted warnings = %q, want one naming %s", named, testSubscription)
	}
}

func TestDiscoveryListsVaultsOnlyForVaultContents(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-vaults", http.StatusForbidden)
	res := scanScoped(t, f, testConfig(), []record.Unit{instanceOf(UnitRoleAssignments, "*")})
	if got := res.coverage(t, UnitSubscriptions); got.Status != record.StatusComplete {
		t.Errorf("subscriptions = %+v, want complete", got)
	}
}

func TestThrottledVaultIsReported(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("billing-kv/certificates", http.StatusTooManyRequests)
	res := scanSubscription(t, f)
	got := res.coverageOf(t, inVault(UnitCertificates, "billing-kv"))
	if got.Status != record.StatusFailed || got.Reason != "throttled" {
		t.Errorf("certificates of billing-kv = %+v, want failed as throttled", got)
	}
	if got := res.coverageOf(t, inVault(UnitCertificates, "shared-kv")); got.Status !=
		record.StatusComplete {
		t.Errorf("certificates of shared-kv = %+v, want complete", got)
	}
}

func TestNextLinkToAnotherHostIsRefused(t *testing.T) {
	f := newFakeAzure(t)
	f.foreignNext = true
	res := scanSubscription(t, f)
	got := res.coverageOf(t, inVault(UnitSecrets, "billing-kv"))
	if got.Status != record.StatusPartial || got.Reason != "provider_error" {
		t.Errorf("secrets = %+v, want partial after refusing the link", got)
	}
	if f.attackerCalled != 0 {
		t.Errorf("the connector followed a next link to another host %d times", f.attackerCalled)
	}
}

func TestVaultListNextLinkToAnotherHostIsRefused(t *testing.T) {
	f := newFakeAzure(t)
	f.foreignARMNext = true
	got := scanSubscription(t, f).coverage(t, UnitVaults)
	if got.Status == record.StatusComplete {
		t.Errorf("vaults = %+v, want a failure after refusing the link", got)
	}
	if f.attackerCalled != 0 {
		t.Errorf("the connector followed a vault list link to another host %d times",
			f.attackerCalled)
	}
}

func TestBadConfigIsRefused(t *testing.T) {
	const notTenant = "must be the tenant ID, a GUID"
	for name, tt := range map[string]struct {
		config map[string]string
		want   string
	}{
		"path":           {map[string]string{configTenantID: "../tenants"}, notTenant},
		"domain name":    {map[string]string{configTenantID: "contoso.onmicrosoft.com"}, notTenant},
		"empty":          {map[string]string{configTenantID: ""}, "is required"},
		"malformed GUID": {map[string]string{configTenantID: testTenant[1:]}, notTenant},
		"not a subscription ID": {
			map[string]string{configTenantID: testTenant, configSubscriptions: "prod"},
			"not a subscription ID",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAzure(t)
			_, err := discovery.Run(context.Background(), discovery.Scan{
				Connector: testConnector(f), HTTP: f.client(), Out: &bytes.Buffer{}, Version: "test",
				Config: tt.config,
			})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if tenant := tt.config[configTenantID]; tt.want == notTenant && tenant != "" &&
				strings.Contains(err.Error(), tenant) {
				t.Errorf("error %q repeats the value, which a variable may have given", err)
			}
		})
	}
}

func TestCheckPredictsEachUnit(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("billing-kv/keys", http.StatusForbidden)
	predictions, err := testConnector(f).Check(context.Background(), sdk.Request{
		Config: testConfig(), HTTP: f.client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	got := map[record.Unit]sdk.Access{}
	for _, p := range predictions {
		got[p.Unit] = p.Access
	}
	want := map[record.Unit]sdk.Access{
		discoveryUnit:                             sdk.AccessSufficient,
		unit(UnitVaults):                          sdk.AccessSufficient,
		inVault(UnitSecrets, "billing-kv"):        sdk.AccessSufficient,
		inVault(UnitKeys, "billing-kv"):           sdk.AccessInsufficient,
		inVault(UnitKeys, "shared-kv"):            sdk.AccessSufficient,
		inVault(UnitCertificates, "shared-kv"):    sdk.AccessSufficient,
		instanceOf(UnitVaults, emptySubscription): sdk.AccessSufficient,
	}
	for unit, access := range want {
		if got[unit] != access {
			t.Errorf("%s = %s, want %s", unit, got[unit], access)
		}
	}
}

// Only a 403 can be fixed with a role. A 401 means Azure refused the token.
func TestCheckTellsARefusedTokenFromAMissingRole(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusForbidden:    "assign the Reader role",
		http.StatusUnauthorized: "did not accept the access token",
	} {
		f := newFakeAzure(t)
		f.fail("arm-vaults", status)
		got := checkUnit(t, f, unit(UnitVaults))
		if got.Access != sdk.AccessInsufficient || !strings.Contains(got.Detail, want) {
			t.Errorf("HTTP %d: vaults = %+v, want insufficient naming %q", status, got, want)
		}
	}
}

func checkUnit(t *testing.T, f *fakeAzure, unit record.Unit) sdk.Prediction {
	t.Helper()
	predictions, err := testConnector(f).Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: f.client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		if p.Unit == unit {
			return p
		}
	}
	t.Fatalf("Check predicted nothing for %s", unit)
	return sdk.Prediction{}
}

// addFirstRBACVault adds an Azure RBAC vault that sorts before billing-kv and
// is served by shared-kv's server.
func addFirstRBACVault(f *fakeAzure) {
	f.fixture.Vaults = append(f.fixture.Vaults, json.RawMessage(`{
		"id": "/subscriptions/`+testSubscription+
		`/resourceGroups/aardvark/providers/Microsoft.KeyVault/vaults/aardvark-kv",
		"name": "aardvark-kv",
		"properties": {"tenantId": "`+testTenant+`", "vaultUri": "`+
		f.vaults["shared-kv"].URL+`/", "enableRbacAuthorization": true}
	}`))
}

type vaultExpect struct {
	access  sdk.Access
	detail  []string
	notInIt []string
}

// In the fixture, billing-kv uses access policies and shared-kv uses Azure
// RBAC. Each model ignores the other's permissions, so each needs its own
// advice.
func TestCheckJudgesVaultsByTheirPermissionModel(t *testing.T) {
	const (
		rbacRefused   = "insufficient for vaults using Azure RBAC: assign Key Vault Reader"
		policyRefused = "insufficient for vaults using access policies: add an access policy"
		rbacUnknown   = "undetermined for vaults using Azure RBAC"
		secretsAdvice = "with secrets/list, or switch them to Azure RBAC"
		keysAdvice    = "with keys/list and keys/get, or switch them to Azure RBAC"
		docs          = "see docs/connect/azure.md"
		notAccepted   = "Azure did not accept the access token"
		forbidden     = http.StatusForbidden
		policyVault   = "billing-kv/"
		rbacVault     = "shared-kv/"
	)
	ok := vaultExpect{access: sdk.AccessSufficient}
	tests := []struct {
		name         string
		unitID       string
		fail         map[string]int
		rbacFirst    bool
		policy, rbac vaultExpect
	}{
		{name: "both readable", unitID: UnitSecrets, policy: ok, rbac: ok},
		{
			name: "access-policy vault refused", unitID: UnitSecrets,
			fail: map[string]int{policyVault + "secrets": forbidden},
			policy: vaultExpect{
				sdk.AccessInsufficient,
				[]string{policyRefused, secretsAdvice, docs},
				[]string{"Key Vault Reader", "Azure RBAC:"},
			},
			rbac: ok,
		},
		{
			// aardvark-kv is tried first, so its answer is used for shared-kv
			// too.
			name: "RBAC vault probed first", unitID: UnitSecrets, rbacFirst: true,
			fail:   map[string]int{policyVault + "secrets": forbidden, rbacVault + "secrets": forbidden},
			policy: vaultExpect{access: sdk.AccessInsufficient, detail: []string{policyRefused}},
			rbac:   vaultExpect{access: sdk.AccessInsufficient, detail: []string{rbacRefused}},
		},
		{
			name: "RBAC vault refused", unitID: UnitKeys,
			fail:   map[string]int{rbacVault + "keys": forbidden},
			policy: ok,
			rbac: vaultExpect{
				sdk.AccessInsufficient,
				[]string{rbacRefused, docs},
				[]string{"add an access policy", "access policies"},
			},
		},
		{
			name: "both refused", unitID: UnitKeys,
			fail:   map[string]int{rbacVault + "keys": forbidden, policyVault + "keys": forbidden},
			policy: vaultExpect{access: sdk.AccessInsufficient, detail: []string{policyRefused, keysAdvice}},
			rbac:   vaultExpect{access: sdk.AccessInsufficient, detail: []string{rbacRefused}},
		},
		{
			name: "access-policy vault refused the token", unitID: UnitSecrets,
			fail: map[string]int{policyVault + "secrets": http.StatusUnauthorized},
			policy: vaultExpect{
				sdk.AccessInsufficient,
				[]string{"insufficient for vaults using access policies: " + notAccepted},
				[]string{"add an access policy"},
			},
			rbac: ok,
		},
		{
			name: "RBAC vault unknown", unitID: UnitCertificates,
			fail:   map[string]int{rbacVault + "certificates": http.StatusNotFound},
			policy: ok,
			rbac:   vaultExpect{sdk.AccessUndetermined, []string{rbacUnknown}, []string{docs}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAzure(t)
			if tt.rbacFirst {
				addFirstRBACVault(f)
			}
			for target, status := range tt.fail {
				f.fail(target, status)
			}
			predictions := checkAll(t, f)
			checkVault(t, predictions, inVault(tt.unitID, "billing-kv"), tt.policy)
			checkVault(t, predictions, inVault(tt.unitID, "shared-kv"), tt.rbac)
		})
	}
}

func checkAll(t *testing.T, f *fakeAzure) map[record.Unit]sdk.Prediction {
	t.Helper()
	predictions, err := testConnector(f).Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: f.client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	byUnit := map[record.Unit]sdk.Prediction{}
	for _, p := range predictions {
		byUnit[p.Unit] = p
	}
	return byUnit
}

func checkVault(
	t *testing.T, predictions map[record.Unit]sdk.Prediction, unit record.Unit, want vaultExpect,
) {
	t.Helper()
	got, ok := predictions[unit]
	if !ok {
		t.Fatalf("Check predicted nothing for %s", unit)
	}
	if got.Access != want.access {
		t.Errorf("%s = %s (%s), want %s", unit, got.Access, got.Detail, want.access)
	}
	if want.access == sdk.AccessSufficient && got.Detail != "" {
		t.Errorf("%s detail = %q, want none when the vault is readable", unit, got.Detail)
	}
	for _, text := range want.detail {
		if !strings.Contains(got.Detail, text) {
			t.Errorf("%s detail = %q, want it to contain %q", unit, got.Detail, text)
		}
	}
	for _, unwanted := range want.notInIt {
		if strings.Contains(got.Detail, unwanted) {
			t.Errorf("%s detail = %q, want no %q", unit, got.Detail, unwanted)
		}
	}
}

func TestCheckNamesOnlyThePermissionModelsInUse(t *testing.T) {
	f := newFakeAzure(t)
	f.fixture.Vaults = f.fixture.Vaults[1:]
	f.fail("shared-kv/secrets", http.StatusForbidden)
	predictions := checkAll(t, f)
	got := predictions[inVault(UnitSecrets, "shared-kv")]
	if got.Access != sdk.AccessInsufficient || strings.Contains(got.Detail, "access policies") {
		t.Errorf("secrets = %+v, want insufficient for Azure RBAC only", got)
	}
	for unit := range predictions {
		if perVault(unit.Kind()) && unit != inVault(unit.Kind(), "shared-kv") {
			t.Errorf("Check predicted %s, which is not a listed vault's unit", unit)
		}
	}
}

type cancelOnProbe struct {
	next   http.RoundTripper
	cancel context.CancelFunc
}

func (c cancelOnProbe) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/secrets" {
		c.cancel()
	}
	return c.next.RoundTrip(req)
}

// A cancelled check must not turn the stopped requests into predictions.
func TestCheckCancelledDuringAVaultProbeFails(t *testing.T) {
	f := newFakeAzure(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := *f.client()
	client.Transport = cancelOnProbe{next: client.Transport, cancel: cancel}
	config := testConfig()
	config[configSubscriptions] = testSubscription
	predictions, err := testConnector(f).Check(ctx, sdk.Request{Config: config, HTTP: &client})
	if !errors.Is(err, context.Canceled) || predictions != nil {
		t.Errorf("Check = %d predictions, %v, want none and the cancellation",
			len(predictions), err)
	}
}

func (r scanResult) coveredUnits(t *testing.T) []record.Unit {
	t.Helper()
	trailer, ok := r.lines[len(r.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	var units []record.Unit
	for _, assertion := range trailer.Coverage {
		units = append(units, assertion.Unit)
	}
	slices.Sort(units)
	return units
}

func TestScanCoversTheTenantsEnabledSubscriptions(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	var want []record.Unit
	for _, sub := range []string{testSubscription, emptySubscription} {
		for _, step := range unitPlan {
			if step.contents == nil {
				want = append(want, instanceOf(step.id, sub))
			}
		}
	}
	want = append(want, perVaultUnits()...)
	want = append(want, discoveryUnit, inheritedUnit)
	slices.Sort(want)
	if got := res.coveredUnits(t); !slices.Equal(got, want) {
		t.Errorf("covered = %v, want %v", got, want)
	}
	trailer, _ := res.lines[len(res.lines)-1].(record.Trailer)
	for _, assertion := range trailer.Coverage {
		if assertion.Status != record.StatusComplete {
			t.Errorf("%s = %+v, want complete", assertion.Unit, assertion)
		}
	}
}

func TestAllowListLimitsTheSubscriptions(t *testing.T) {
	config := testConfig()
	config[configSubscriptions] = emptySubscription
	res := scanWith(t, newFakeAzure(t), config)
	for _, unit := range res.coveredUnits(t) {
		if strings.Contains(string(unit), testSubscription) {
			t.Errorf("covered %s, which the allow-list leaves out", unit)
		}
	}
	if len(res.entries()) != 0 {
		t.Errorf("entries = %d, want none from the empty subscription", len(res.entries()))
	}
}

// The warning has the error's details, which the reason code does not.
func TestUnreadableVaultIsNamedInAWarning(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("billing-kv/secrets", http.StatusForbidden)
	res := scanSubscription(t, f)
	var warnings []record.Warning
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok {
			warnings = append(warnings, w)
		}
	}
	want := inVault(UnitSecrets, "billing-kv")
	if len(warnings) != 1 || warnings[0].Unit != want ||
		!strings.Contains(warnings[0].Message, "billing-kv") {
		t.Errorf("warnings = %+v, want one naming billing-kv in %s", warnings, want)
	}
}

func TestSubscriptionListNextLinkToAnotherHostIsRefused(t *testing.T) {
	f := newFakeAzure(t)
	f.foreignSubscriptionNext = true
	res := scanWith(t, f, testConfig())
	trailer, ok := res.lines[len(res.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	var got record.Assertion
	for _, assertion := range trailer.Coverage {
		if assertion.Unit == discoveryUnit {
			got = assertion
		}
	}
	if got.Unit == "" || got.Status == record.StatusComplete {
		t.Errorf("subscriptions = %+v, want a failure after refusing the link", got)
	}
	if f.attackerCalled != 0 {
		t.Errorf("the connector followed a subscription list link to another host %d times",
			f.attackerCalled)
	}
}

func TestCheckLeavesSubscriptionsPastTheProbeLimitUndetermined(t *testing.T) {
	f := newFakeAzure(t)
	for n := range maxProbed + 5 {
		f.fixture.Subscriptions = append(f.fixture.Subscriptions, json.RawMessage(fmt.Sprintf(
			`{"subscriptionId":"aaaaaaaa-0000-0000-0000-%012d","tenantId":%q,"state":"Enabled"}`,
			n, testTenant)))
	}
	predictions, err := testConnector(f).Check(context.Background(), sdk.Request{
		Config: testConfig(), HTTP: f.client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	notProbed := map[string]bool{}
	for _, p := range predictions {
		if strings.Contains(p.Detail, "not probed") {
			if p.Access != sdk.AccessUndetermined {
				t.Errorf("%s = %s, want undetermined", p.Unit, p.Access)
			}
			_, subscription, _ := strings.Cut(string(p.Unit), "/")
			notProbed[subscription] = true
		}
	}
	// The fixture has two enabled subscriptions in the tenant, and the test
	// adds more. Those past maxProbed are not probed.
	if want := 2 + maxProbed + 5 - maxProbed; len(notProbed) != want {
		t.Errorf("%d subscriptions not probed, want %d", len(notProbed), want)
	}
}

func TestAllowListedSubscriptionAzureDoesNotListIsWarned(t *testing.T) {
	missing := "66666666-6666-6666-6666-666666666666"
	config := testConfig()
	config[configSubscriptions] = emptySubscription + "," + missing
	res := scanWith(t, newFakeAzure(t), config)
	var warnings []record.Warning
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "subscription_not_listed" {
			warnings = append(warnings, w)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Message, missing) {
		t.Errorf("warnings = %+v, want one naming %s", warnings, missing)
	}
}

// A vault missing from the list was deleted. A missing subscription may only
// mean that Ilune lost its role.
func TestOnlyVaultAreasAreAbsentWhenUnlisted(t *testing.T) {
	vaultAreas := []string{UnitSecrets, UnitKeys, UnitCertificates}
	for _, kind := range (&Connector{}).Metadata().Units {
		if want := slices.Contains(vaultAreas, kind.ID); kind.AbsentWhenUnlisted != want {
			t.Errorf("%s: AbsentWhenUnlisted = %v, want %v", kind.ID, kind.AbsentWhenUnlisted, want)
		}
	}
}
