package kubernetes

import (
	"bufio"
	"bytes"
	"context"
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

const testCluster = "c1u5t3r-0000-0000-0000-000000000001"

func testConnector() *Connector {
	return &Connector{sleep: func(context.Context, time.Duration) error { return nil }}
}

func testConfig(f *fakeCluster) map[string]string {
	return map[string]string{configServer: f.server.URL}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanCluster(t *testing.T, f *fakeCluster) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	_, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(), Config: testConfig(f), HTTP: f.server.Client(),
		Out: &out, Version: "test",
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

func keys[T record.Line](r scanResult, key func(T) string) []string {
	var out []string
	for _, line := range r.lines {
		if typed, ok := line.(T); ok {
			out = append(out, key(typed))
		}
	}
	slices.Sort(out)
	return out
}

func TestConformance(t *testing.T) {
	f := newFakeCluster(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}

func TestScanReadsTheCluster(t *testing.T) {
	f := newFakeCluster(t)
	res := scanCluster(t, f)
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("secret data or an annotation reached the output")
	}
	if f.fullSecretLists != 0 {
		t.Fatalf("%d secret lists were not asked for as metadata only", f.fullSecretLists)
	}
	for _, unit := range []string{
		UnitServiceAccounts, UnitServiceAccountTokens, UnitSecrets, UnitRoleBindings,
	} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	prefix := testCluster + "/"
	accounts := keys(res, func(i record.Identity) string { return i.Key })
	wantAccounts := []string{
		"k8s-sa:" + prefix + "ci/deployer", "k8s-sa:" + prefix + "kube-system/coredns",
		"k8s-sa:" + prefix + "payments/default",
	}
	if !slices.Equal(accounts, wantAccounts) {
		t.Errorf("service accounts = %v, want %v (both pages)", accounts, wantAccounts)
	}
	holders := keys(res, func(c record.Credential) string {
		return c.Key + " held by " + c.Holder.Key
	})
	wantHolders := []string{
		"k8s-sa-token:" + prefix + "ci/deployer-token held by k8s-sa:" + prefix + "ci/deployer",
	}
	if !slices.Equal(holders, wantHolders) {
		t.Errorf("token credentials = %v, want %v", holders, wantHolders)
	}
	entries := keys(res, func(e record.SecretEntry) string { return e.Key + " in " + e.Store.Key })
	want := []string{
		"k8s-secret:" + prefix + "payments/db-credentials in k8s-namespace:" + prefix + "payments",
		"k8s-secret:" + prefix + "payments/ingress-tls in k8s-namespace:" + prefix + "payments",
	}
	if !slices.Equal(entries, want) {
		t.Errorf("secret entries = %v, want %v (token secret left out)", entries, want)
	}
}

func TestSystemAccountsBelongToThePlatform(t *testing.T) {
	res := scanCluster(t, newFakeCluster(t))
	for _, line := range res.lines {
		identity, ok := line.(record.Identity)
		if !ok {
			continue
		}
		want := record.OriginInternal
		if identity.Attributes["namespace"] == "kube-system" {
			want = record.OriginPlatform
		}
		if identity.Origin != want {
			t.Errorf("%s origin = %s, want %s", identity.Key, identity.Origin, want)
		}
	}
}

func TestBindingsGrantServiceAccountsOnly(t *testing.T) {
	res := scanCluster(t, newFakeCluster(t))
	var grants []record.Relationship
	for _, line := range res.lines {
		if grant, ok := line.(record.Relationship); ok {
			grants = append(grants, grant)
		}
	}
	if len(grants) != 2 {
		t.Fatalf("grants = %+v, want the two service account bindings", grants)
	}
	admin, reader := grants[0], grants[1]
	adminRole, _ := admin.Attributes["grant"].(map[string]any)
	if admin.From.Key != "k8s-sa:"+testCluster+"/ci/deployer" ||
		admin.To.Key != "k8s-cluster:"+testCluster || admin.Attributes["privileged"] != true ||
		adminRole["key"] != "k8s-clusterrole:"+testCluster+"/cluster-admin" {
		t.Errorf("cluster-admin grant = %+v", admin)
	}
	readerRole, _ := reader.Attributes["grant"].(map[string]any)
	// A subject without a namespace takes the binding's namespace.
	if reader.From.Key != "k8s-sa:"+testCluster+"/payments/default" ||
		reader.To.Key != "k8s-namespace:"+testCluster+"/payments" ||
		reader.Attributes["privileged"] != false ||
		readerRole["key"] != "k8s-role:"+testCluster+"/payments/config-reader" {
		t.Errorf("namespace grant = %+v", reader)
	}
}

// One failed lookup must not fail every unit for the rest of the scan.
func TestClusterLookupIsRetriedByLaterUnits(t *testing.T) {
	f := newFakeCluster(t)
	f.failFirst("/api/v1/namespaces/kube-system", http.StatusServiceUnavailable, 5)
	res := scanCluster(t, f)
	if got := res.coverage(t, UnitServiceAccounts); got.Status == record.StatusComplete {
		t.Errorf("service_accounts = %+v, want the failed lookup to fail it", got)
	}
	if got := res.coverage(t, UnitRoleBindings); got.Status != record.StatusComplete {
		t.Errorf("role_bindings = %+v, want complete once the lookup succeeds", got)
	}
}

func TestRefusalsSkipOnlyTheirUnits(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/secrets", http.StatusForbidden)
	f.fail(rbacPath+"/clusterrolebindings", http.StatusForbidden)
	res := scanCluster(t, f)
	for _, unit := range []string{UnitServiceAccountTokens, UnitSecrets, UnitRoleBindings} {
		got := res.coverage(t, unit)
		if got.Status != record.StatusSkipped || got.Reason != "permission_missing" {
			t.Errorf("%s = %+v, want skipped for lack of permission", unit, got)
		}
	}
	if got := res.coverage(t, UnitServiceAccounts).Status; got != record.StatusComplete {
		t.Errorf("service_accounts = %s, want complete", got)
	}
}

func TestThrottlingIsReported(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/serviceaccounts", http.StatusTooManyRequests)
	got := scanCluster(t, f).coverage(t, UnitServiceAccounts)
	if got.Status != record.StatusFailed || got.Reason != "throttled" {
		t.Errorf("service_accounts = %+v, want failed as throttled", got)
	}
}

func TestWithoutTheClusterIDNothingIsRead(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/namespaces/kube-system", http.StatusForbidden)
	res := scanCluster(t, f)
	for _, unit := range []string{
		UnitServiceAccounts, UnitServiceAccountTokens, UnitSecrets, UnitRoleBindings,
	} {
		if got := res.coverage(t, unit).Status; got != record.StatusSkipped {
			t.Errorf("%s = %s, want skipped", unit, got)
		}
	}
}

func TestServerMustBeHTTPS(t *testing.T) {
	for server, valid := range map[string]bool{
		"https://k8s.example.test:6443":                             true,
		"https://k8s.example.test/":                                 true,
		"http://k8s.example.test:6443":                              false,
		"https://k8s.example.test/api":                              false,
		"k8s.example.test:6443":                                     false,
		"https://u:SECRET-VALUE-MUST-NEVER-APPEAR@k8s.example.test": false,
		"https://k8s.example.test/#x":                               false,
	} {
		if _, err := baseURL(server); (err == nil) != valid {
			t.Errorf("baseURL(%q) error = %v, want valid %v", server, err, valid)
		}
	}
}

var allUnits = []string{
	UnitServiceAccounts, UnitServiceAccountTokens, UnitSecrets, UnitRoleBindings,
}

// checkHints runs Check and returns the hint for each unit. It fails the test
// unless exactly the units in refused are insufficient.
func checkHints(t *testing.T, f *fakeCluster, refused ...string) map[string]string {
	t.Helper()
	predictions, err := testConnector().Check(context.Background(), sdk.Request{
		Config: testConfig(f), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	hints := map[string]string{}
	for _, p := range predictions {
		unit, _, _ := strings.Cut(string(p.Unit), "/")
		want := sdk.AccessSufficient
		if slices.Contains(refused, unit) {
			want = sdk.AccessInsufficient
		}
		if p.Access != want {
			t.Errorf("%s = %s, want %s", p.Unit, p.Access, want)
		}
		hints[unit] = p.Detail
	}
	for _, unit := range allUnits {
		if _, ok := hints[unit]; !ok {
			t.Fatalf("Check predicted nothing for %s", unit)
		}
	}
	return hints
}

func readerHinted(t *testing.T, hints map[string]string, units ...string) {
	t.Helper()
	for _, unit := range units {
		hint := hints[unit]
		if !strings.Contains(hint, "ilune-reader ClusterRole") ||
			strings.Contains(hint, "ilune-secrets-reader") {
			t.Errorf("%s hint = %q, want ilune-reader", unit, hint)
		}
	}
}

func TestCheckHintNamesTheReaderRole(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/serviceaccounts", http.StatusForbidden)
	f.fail(rbacPath+"/rolebindings", http.StatusForbidden)
	hints := checkHints(t, f, UnitServiceAccounts, UnitRoleBindings)
	readerHinted(t, hints, UnitServiceAccounts, UnitRoleBindings)
}

// Without list secrets, the hint must name ilune-secrets-reader, not
// ilune-reader, which the service account may already have.
func TestCheckHintNamesTheSecretsRole(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/secrets", http.StatusForbidden)
	hints := checkHints(t, f, UnitServiceAccountTokens, UnitSecrets)
	for _, unit := range []string{UnitServiceAccountTokens, UnitSecrets} {
		hint := hints[unit]
		for _, want := range []string{
			"ilune-secrets-reader", "optional", "every secret's data", "connectors/kubernetes/SETUP.md",
		} {
			if !strings.Contains(hint, want) {
				t.Errorf("%s hint = %q, want it to name %q", unit, hint, want)
			}
		}
	}
}

// ilune-reader grants reading the cluster ID, which every unit needs.
func TestCheckHintNamesTheReaderRoleForTheClusterID(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/namespaces/kube-system", http.StatusForbidden)
	readerHinted(t, checkHints(t, f, allUnits...), allUnits...)
}

// Binding a role cannot fix a refused token.
func TestCheckHintNamesTheTokenWhenTheClusterRefusesIt(t *testing.T) {
	f := newFakeCluster(t)
	f.fail("/api/v1/namespaces/kube-system", http.StatusUnauthorized)
	for unit, hint := range checkHints(t, f, allUnits...) {
		if !strings.Contains(hint, "did not accept the token") ||
			strings.Contains(hint, "ClusterRole") {
			t.Errorf("%s hint = %q, want one about the token", unit, hint)
		}
	}
}

// role_bindings needs two lists, so it is insufficient if either one is
// refused.
func TestCheckPredictsEachUnit(t *testing.T) {
	for _, refused := range []string{"/rolebindings", "/clusterrolebindings"} {
		t.Run(refused, func(t *testing.T) {
			f := newFakeCluster(t)
			f.fail(rbacPath+refused, http.StatusForbidden)
			predictions, err := testConnector().Check(context.Background(), sdk.Request{
				Config: testConfig(f), HTTP: f.server.Client(),
			})
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			for _, p := range predictions {
				want := sdk.AccessSufficient
				if p.Unit == instance(UnitRoleBindings) {
					want = sdk.AccessInsufficient
				}
				if p.Access != want {
					t.Errorf("%s = %s, want %s", p.Unit, p.Access, want)
				}
			}
			if f.fullSecretLists != 0 {
				t.Error("Check asked for secrets with their data")
			}
		})
	}
}
