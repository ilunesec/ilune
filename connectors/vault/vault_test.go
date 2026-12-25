package vault

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

var scanTime = time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

func testConnector() *Connector {
	return &Connector{
		now:   func() time.Time { return scanTime },
		sleep: func(context.Context, time.Duration) error { return nil },
	}
}

const (
	reasonPermissionMissing = fetch.ReasonPermissionMissing
	reasonProviderError     = fetch.ReasonProviderError
)

func testConfig(f *fakeVault) map[string]string {
	return map[string]string{configAddress: f.server.URL}
}

type scanResult struct {
	outcome record.Outcome
	err     error
	raw     string
	lines   []record.Line
}

func scanCluster(t *testing.T, f *fakeVault) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	res.outcome, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(),
		Config:    testConfig(f),
		HTTP:      f.server.Client(),
		Out:       &out,
		Version:   "test",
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

func (r scanResult) coverage(t *testing.T, unitID string) record.Assertion {
	t.Helper()
	trailer, ok := r.lines[len(r.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	for _, assertion := range trailer.Coverage {
		if assertion.Unit == instance(unitID) {
			return assertion
		}
	}
	t.Fatalf("no coverage assertion for %s", unitID)
	return record.Assertion{}
}

func find[T record.Line](t *testing.T, r scanResult, key string) T {
	t.Helper()
	for _, line := range r.lines {
		if typed, ok := line.(T); ok && keyOf(line) == key {
			return typed
		}
	}
	var zero T
	t.Fatalf("no %T with key %q in the stream", zero, key)
	return zero
}

func keyOf(line record.Line) string {
	switch typed := line.(type) {
	case record.Identity:
		return typed.Key
	case record.Credential:
		return typed.Key
	case record.SecretEntry:
		return typed.Key
	case record.Relationship:
		return typed.Key
	default:
		return ""
	}
}

func TestDiscoverReadsTheWholeCluster(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if res.outcome != record.OutcomeComplete {
		t.Errorf("outcome = %q, want complete", res.outcome)
	}
	trailer := res.lines[len(res.lines)-1].(record.Trailer)
	want := map[record.Type]int{
		record.TypeIdentity: 5, record.TypeCredential: 2, record.TypeRelationship: 9,
	}
	for recordType, count := range want {
		if trailer.Records[recordType] != count {
			t.Errorf("%s records = %d, want %d", recordType, trailer.Records[recordType], count)
		}
	}
	for _, leaked := range []string{"FREE-TEXT-MUST-NEVER-APPEAR", "BEGIN CERTIFICATE"} {
		if strings.Contains(res.raw, leaked) {
			t.Errorf("the stream contains %q", leaked)
		}
	}
}

func TestAppRoleMapping(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))

	role := find[record.Identity](t, res, "vault-approle:cluster-1/approle/ci")
	if role.Kind != kindAppRoleRole || role.Category != record.CategoryWorkload ||
		role.Attributes["mount"] != "approle/" || role.Attributes["bind_secret_id"] != true {
		t.Errorf("role = %+v", role)
	}

	never := find[record.Credential](t, res, "vault-secret-id:cluster-1/approle/ci/acc-1")
	if never.Kind != record.CredentialSecret || never.Expiry != record.ExpiryNone ||
		never.State != record.CredentialActive || never.Identifiers["accessor"] != "acc-1" ||
		never.Holder.Key != role.Key || never.Attributes["valid_from"] != "2026-01-01T00:00:00Z" {
		t.Errorf("secret ID without expiry = %+v", never)
	}
	expired := find[record.Credential](t, res, "vault-secret-id:cluster-1/approle/ci/acc-2")
	if expired.Expiry != "2026-06-01T00:00:00Z" || expired.State != record.CredentialInactive {
		t.Errorf("expired secret ID = %+v", expired)
	}

	grant := find[record.Relationship](t, res,
		"vault-policy-grant:vault-approle:cluster-1/approle/ci/deploy")
	if grant.Rel != record.RelHasPermission || grant.Attributes["privileged"] != false {
		t.Errorf("grant = %+v", grant)
	}
}

// The fixture's role uses "policies", the name that older Vault versions use.
func TestRootPolicyIsPrivileged(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	grant := find[record.Relationship](t, res,
		"vault-policy-grant:vault-approle:cluster-1/approle/batch/root")
	if grant.Attributes["privileged"] != true {
		t.Errorf("root grant = %+v", grant)
	}
}

// A JWT role's trust must use the same key as the Entra connector's, so that
// one workload shows as one.
func TestJWTTrustSharesTheSubjectKey(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	trust := find[record.Relationship](t, res, "vault-trust:cluster-1/jwt/deploy-prod")
	want := "oidc-subject:https://token.actions.githubusercontent.com|" +
		"repo:example/billing:environment:prod"
	if trust.Rel != record.RelFederatedWith || trust.To.Key != want ||
		trust.To.RefKind != record.RefExternalSubject {
		t.Errorf("trust = %+v", trust)
	}
}

func TestOIDCRolesAreNotRecorded(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	for _, line := range res.lines {
		if strings.Contains(keyOf(line), "people") {
			t.Errorf("an OIDC role was recorded: %s", keyOf(line))
		}
	}
	if got := res.coverage(t, UnitJWTRoles); got.Status != record.StatusComplete {
		t.Errorf("jwt_roles = %+v, want complete", got)
	}
}

// Vault also serves the JWT plugin as "oidc", and such a mount can hold machine
// roles. Skipping it would report jwt_roles complete without reading them.
func TestJWTRolesOnOIDCMountsAreRead(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	role := find[record.Identity](t, res, "vault-jwt-role:cluster-1/oidc/ci-deploy")
	if role.Kind != kindJWTRole {
		t.Errorf("role = %+v", role)
	}
	trust := find[record.Relationship](t, res, "vault-trust:cluster-1/oidc/ci-deploy")
	if trust.To.Key != "oidc-subject:https://login.example.test|pipeline:42" {
		t.Errorf("trust = %+v", trust)
	}
}

func TestKubernetesTrustsEveryBoundServiceAccount(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	for _, account := range []string{"api", "worker"} {
		trust := find[record.Relationship](t, res,
			"vault-trust:cluster-1/kubernetes/app|prod/"+account)
		want := "k8s-serviceaccount:https://k8s.example.test:6443|prod/" + account
		if trust.To.Key != want ||
			trust.Attributes["subject"] != "system:serviceaccount:prod:"+account {
			t.Errorf("trust for %s = %+v", account, trust)
		}
	}
}

// A role over maxRolePairs keeps its identity but not its trusts. The other
// roles must still be read.
func TestOversizedKubernetesRoleLeavesTheUnitPartial(t *testing.T) {
	f := newFakeVault(t)
	names := make([]string, 100)
	namespaces := make([]string, maxRolePairs/100+1)
	for i := range names {
		names[i] = fmt.Sprintf("account-%d", i)
	}
	for i := range namespaces {
		namespaces[i] = fmt.Sprintf("namespace-%d", i)
	}
	huge, err := json.Marshal(map[string]any{
		"bound_service_account_names": names, "bound_service_account_namespaces": namespaces,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.fixture.Reads["auth/kubernetes/role/huge"] = huge
	f.fixture.Lists["auth/kubernetes/role"] = []string{"huge", "app"}
	res := scanCluster(t, f)
	got := res.coverage(t, UnitKubernetesRoles)
	if got.Status != record.StatusPartial || got.Reason != fetch.ReasonLimitExceeded {
		t.Errorf("kubernetes_roles = %+v, want partial with %s", got, fetch.ReasonLimitExceeded)
	}
	find[record.Identity](t, res, "vault-k8s-role:cluster-1/kubernetes/huge")
	if !strings.Contains(res.raw, `"code":"role_too_large"`) ||
		!strings.Contains(res.raw, "role huge") {
		t.Error("no warning names the oversized role")
	}
	find[record.Relationship](t, res, "vault-trust:cluster-1/kubernetes/app|prod/api")
	for _, line := range res.lines {
		if strings.HasPrefix(keyOf(line), "vault-trust:cluster-1/kubernetes/huge|") {
			t.Fatalf("the oversized role's binding %s was recorded", keyOf(line))
		}
	}
}

func TestUnitSkippedWithoutPermission(t *testing.T) {
	f := newFakeVault(t)
	f.fail("auth/jwt/role", http.StatusForbidden)
	res := scanCluster(t, f)
	got := res.coverage(t, UnitJWTRoles)
	if got.Status != record.StatusSkipped || got.Reason != reasonPermissionMissing {
		t.Errorf("jwt_roles = %+v, want skipped with %s", got, reasonPermissionMissing)
	}
	if got := res.coverage(t, UnitAppRoleRoles); got.Status != record.StatusComplete {
		t.Errorf("approle_roles = %+v, want complete", got)
	}
	if res.outcome != record.OutcomeCompleteWithWarnings {
		t.Errorf("outcome = %q, want complete_with_warnings", res.outcome)
	}
}

func TestNoUnitCompletesWithoutTheAuthMethods(t *testing.T) {
	f := newFakeVault(t)
	f.fail("sys/auth", http.StatusForbidden)
	res := scanCluster(t, f)
	for _, unit := range []string{UnitAppRoleRoles, UnitJWTRoles, UnitKubernetesRoles} {
		if got := res.coverage(t, unit); got.Status != record.StatusSkipped {
			t.Errorf("%s = %+v, want skipped", unit, got)
		}
	}
	// KV secrets do not depend on the auth methods, so that unit still
	// completes.
	if got := res.coverage(t, UnitKVSecrets); got.Status != record.StatusComplete {
		t.Errorf("kv_secrets = %+v, want complete", got)
	}
	if res.outcome == record.OutcomeComplete {
		t.Error("outcome = complete although three units were skipped")
	}
}

// A failed lookup leaves the unit partial, because the role may hold
// credentials that Ilune did not see.
func TestFailedLookupMakesTheUnitPartial(t *testing.T) {
	f := newFakeVault(t)
	f.fail("auth/approle/role/ci/secret-id-accessor/lookup", http.StatusInternalServerError)
	res := scanCluster(t, f)
	got := res.coverage(t, UnitAppRoleRoles)
	if got.Status != record.StatusPartial || got.Reason != reasonProviderError {
		t.Errorf("approle_roles = %+v, want partial with %s", got, reasonProviderError)
	}
}

func TestUnitWithoutMountsIsComplete(t *testing.T) {
	f := newFakeVault(t)
	f.fixture.Reads["sys/auth"] = []byte(`{"token/": {"type": "token"}}`)
	res := scanCluster(t, f)
	for _, unit := range []string{UnitAppRoleRoles, UnitJWTRoles, UnitKubernetesRoles} {
		if got := res.coverage(t, unit); got.Status != record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unit, got)
		}
	}
}

func TestAddressMustBeHTTPS(t *testing.T) {
	for address, valid := range map[string]bool{
		"https://vault.example.test:8200": true,
		"https://vault.example.test/":     true,
		"http://127.0.0.1:8200":           false,
		"https://vault.example.test/v1":   false,
		"https://vault.example.test?ns=a": false,
		"vault.example.test:8200":         false,
		"":                                false,
	} {
		_, err := baseURL(address)
		if (err == nil) != valid {
			t.Errorf("baseURL(%q) error = %v, want valid %v", address, err, valid)
		}
	}
}

// Every unit fails as unreachable, and no line repeats the transport's error.
func TestStoppedVaultIsUnreachable(t *testing.T) {
	f := newFakeVault(t)
	f.server.Close()
	res := scanCluster(t, f)
	for _, unit := range []string{UnitAppRoleRoles, UnitJWTRoles, UnitKubernetesRoles, UnitKVSecrets} {
		got := res.coverage(t, unit)
		if got.Status != record.StatusFailed || got.Reason != fetch.ReasonUnreachable ||
			got.Cause != record.CauseConnectionRefused {
			t.Errorf("%s = %+v, want failed, unreachable, connection_refused", unit, got)
		}
	}
	if strings.Contains(res.raw, "dial tcp") || strings.Contains(res.raw, "connection refused") {
		t.Errorf("the stream quotes the transport's error:\n%s", res.raw)
	}
}

func TestUnauthorizedIsAMissingPermission(t *testing.T) {
	f := newFakeVault(t)
	f.fail("auth/jwt/role", http.StatusUnauthorized)
	got := scanCluster(t, f).coverage(t, UnitJWTRoles)
	if got.Status != record.StatusSkipped || got.Reason != reasonPermissionMissing {
		t.Errorf("jwt_roles = %+v, want skipped with %s", got, reasonPermissionMissing)
	}
	predictions, err := testConnector().Check(context.Background(),
		sdk.Request{Config: testConfig(f), HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		if p.Unit == instance(UnitJWTRoles) && p.Access != sdk.AccessInsufficient {
			t.Errorf("%s = %s, want insufficient", p.Unit, p.Access)
		}
	}
}

func TestCheckPredictsCoverage(t *testing.T) {
	f := newFakeVault(t)
	f.fail("auth/approle/role", http.StatusForbidden)
	predictions, err := testConnector().Check(context.Background(),
		sdk.Request{Config: testConfig(f), HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	want := map[record.Unit]sdk.Access{
		instance(UnitAppRoleRoles):    sdk.AccessInsufficient,
		instance(UnitJWTRoles):        sdk.AccessSufficient,
		instance(UnitKubernetesRoles): sdk.AccessSufficient,
		instance(UnitKVSecrets):       sdk.AccessSufficient,
	}
	for _, prediction := range predictions {
		if prediction.Access != want[prediction.Unit] {
			t.Errorf("%s = %q, want %q", prediction.Unit, prediction.Access, want[prediction.Unit])
		}
		if prediction.Access == sdk.AccessInsufficient &&
			!strings.Contains(prediction.Detail, "secret-id-accessor/lookup") {
			t.Errorf("detail %q does not name the Vault capabilities", prediction.Detail)
		}
	}
}

// Only a 403 can be fixed with a policy, so a 401 says to check the token.
func TestCheckTellsARefusedTokenFromAMissingPolicy(t *testing.T) {
	f := newFakeVault(t)
	f.fail("auth/approle/role", http.StatusUnauthorized)
	predictions, err := testConnector().Check(context.Background(),
		sdk.Request{Config: testConfig(f), HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	i := slices.IndexFunc(predictions, func(p sdk.Prediction) bool {
		return p.Unit == instance(UnitAppRoleRoles)
	})
	if i < 0 {
		t.Fatalf("Check predicted nothing for %s", UnitAppRoleRoles)
	}
	got := predictions[i]
	if got.Access != sdk.AccessInsufficient ||
		!strings.Contains(got.Detail, "did not accept the token") {
		t.Errorf("%s = %+v, want insufficient about the token", got.Unit, got)
	}
}

const testClusterID = "cluster-1"

func TestKVSecretsAreReadFromMetadata(t *testing.T) {
	res := scanCluster(t, newFakeVault(t))
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("a value or custom metadata reached the output")
	}
	if got := res.coverage(t, UnitKVSecrets); got.Status != record.StatusComplete {
		t.Fatalf("kv_secrets = %+v, want complete", got)
	}
	prefix := "vault-kv-secret:" + testClusterID + "/secret/"
	db := find[record.SecretEntry](t, res, prefix+"app/db")
	if db.State != record.CredentialActive || db.Kind != kindKVSecret ||
		db.Store.Key != "vault-mount:"+testClusterID+"/secret" ||
		db.Store.RefKind != record.RefResource || db.Expiry != record.ExpiryNone ||
		db.CreatedAt == nil || !db.CreatedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 123456000, time.UTC)) ||
		db.Attributes["current_version"] != float64(2) || db.Attributes["version_count"] != float64(2) ||
		db.Attributes["mount"] != "secret" {
		t.Errorf("app/db = %+v", db)
	}
	retired := find[record.SecretEntry](t, res, prefix+"app/retired").State
	if got := retired; got != record.CredentialInactive {
		t.Errorf("app/retired = %s, want inactive: its current version was deleted", got)
	}
	destroyed := find[record.SecretEntry](t, res, prefix+"api key").State
	if got := destroyed; got != record.CredentialInactive {
		t.Errorf("api key = %s, want inactive: its current version was destroyed", got)
	}
	for _, line := range res.lines {
		if entry, ok := line.(record.SecretEntry); ok && strings.Contains(entry.Key, "legacy/") {
			t.Errorf("a KV version 1 entry was recorded: %s", entry.Key)
		}
	}
}

func TestRefusedKVFolderMakesTheUnitPartial(t *testing.T) {
	f := newFakeVault(t)
	f.fail("secret/metadata/app/", http.StatusForbidden)
	got := scanCluster(t, f).coverage(t, UnitKVSecrets)
	// "api key" sorts before "app/", so one entry was read before the refusal.
	if got.Status != record.StatusPartial {
		t.Errorf("kv_secrets = %+v, want partial", got)
	}
	if got.Reason != reasonPermissionMissing {
		t.Errorf("reason = %q, want %s", got.Reason, reasonPermissionMissing)
	}
}

// One 503, such as while Vault is being unsealed, must not fail every unit.
func TestClusterAndMountLookupsAreRetriedByLaterUnits(t *testing.T) {
	for _, path := range []string{"sys/health", "sys/auth"} {
		t.Run(path, func(t *testing.T) {
			f := newFakeVault(t)
			f.failFirst(path, http.StatusServiceUnavailable, 5)
			res := scanCluster(t, f)
			if got := res.coverage(t, UnitAppRoleRoles); got.Status == record.StatusComplete {
				t.Errorf("approle_roles = %+v, want the failed lookup to fail it", got)
			}
			if got := res.coverage(t, UnitJWTRoles); got.Status != record.StatusComplete {
				t.Errorf("jwt_roles = %+v, want complete once the lookup succeeds", got)
			}
		})
	}
}

func TestAddressNeverQuotesAPassword(t *testing.T) {
	const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"
	for _, address := range []string{
		"https://u:" + marker + "@vault.example.test",
		"http://u:" + marker + "@vault.example.test:8200/v1",
		"u:" + marker + "@vault.example.test:8200",
	} {
		_, err := baseURL(address)
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("baseURL error = %v, want a refusal without the password", err)
		}
	}
}
