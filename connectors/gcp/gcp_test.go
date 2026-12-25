package gcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

func testConnector(f *fakeSecretManager) *Connector {
	return &Connector{
		base: f.server.URL + "/v1", sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func testConfig() map[string]string {
	return map[string]string{configProjectID: "acme-prod"}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanProject(t *testing.T, f *fakeSecretManager) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	_, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(f), Config: testConfig(), HTTP: f.server.Client(),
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

func TestConformance(t *testing.T) {
	f := newFakeSecretManager(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(f), f.server.Client()
		},
		Config: testConfig(),
	})
}

func TestScanListsSecretsAndServiceAccountGrants(t *testing.T) {
	res := scanProject(t, newFakeSecretManager(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	leaked := strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") ||
		strings.Contains(res.raw, "ada@")
	if leaked {
		t.Fatal("a label, annotation or person reached the output")
	}
	for _, unit := range []string{UnitSecrets, UnitSecretAccessPolicies} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	var entries, grants []string
	for _, line := range res.lines {
		switch typed := line.(type) {
		case record.SecretEntry:
			entries = append(entries, typed.DisplayName+" "+typed.Expiry+" "+
				typed.Attributes["replication"].(string))
		case record.Relationship:
			grants = append(grants, typed.From.Key+" "+
				typed.Attributes["grant"].(map[string]any)["key"].(string))
			if strings.Contains(typed.From.Key, "app@") && typed.Attributes["privileged"] != true {
				t.Error("secretAccessor is not marked privileged")
			}
			if strings.Contains(typed.From.Key, "audit@") && typed.Attributes["conditional"] != true {
				t.Error("a conditional binding is not marked conditional")
			}
		}
	}
	slices.Sort(entries)
	wantEntries := []string{
		"api-key none user_managed", "db-password 2027-01-01T00:00:00Z automatic",
	}
	if !slices.Equal(entries, wantEntries) {
		t.Errorf("entries = %v, want %v (both pages)", entries, wantEntries)
	}
	slices.Sort(grants)
	wantGrants := []string{
		"gcp-sa:app@acme-prod.iam.gserviceaccount.com gcp-role:roles/secretmanager.secretAccessor",
		"gcp-sa:audit@acme-prod.iam.gserviceaccount.com gcp-role:roles/secretmanager.viewer",
	}
	if !slices.Equal(grants, wantGrants) {
		t.Errorf("grants = %v, want %v", grants, wantGrants)
	}
}

func TestUnreadablePolicyLeavesTheUnitPartial(t *testing.T) {
	f := newFakeSecretManager(t)
	f.fail("projects/123456789/secrets/api-key:getIamPolicy", http.StatusForbidden)
	got := scanProject(t, f).coverage(t, UnitSecretAccessPolicies)
	if got.Status != record.StatusPartial || got.Reason != "permission_missing" {
		t.Errorf("secret_access_policies = %+v, want partial", got)
	}
}

func TestRefusedListSkipsBothUnits(t *testing.T) {
	f := newFakeSecretManager(t)
	f.fail("projects/acme-prod/secrets", http.StatusForbidden)
	res := scanProject(t, f)
	for _, unit := range []string{UnitSecrets, UnitSecretAccessPolicies} {
		if got := res.coverage(t, unit).Status; got != record.StatusSkipped {
			t.Errorf("%s = %s, want skipped", unit, got)
		}
	}
}

func TestProjectIDIsChecked(t *testing.T) {
	for _, project := range []string{"", "Acme", "acme/../x", "a"} {
		_, err := testConnector(newFakeSecretManager(t)).newScan(context.Background(),
			sdk.Request{Config: map[string]string{configProjectID: project}})
		if err == nil {
			t.Errorf("project_id %q was accepted", project)
		}
	}
}

func TestCheckPredictsEachUnit(t *testing.T) {
	f := newFakeSecretManager(t)
	f.fail("projects/123456789/secrets/db-password:getIamPolicy", http.StatusForbidden)
	predictions, err := testConnector(f).Check(context.Background(), sdk.Request{
		Config: testConfig(), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	want := map[record.Unit]sdk.Access{
		instance(UnitSecrets):              sdk.AccessSufficient,
		instance(UnitSecretAccessPolicies): sdk.AccessInsufficient,
	}
	for _, p := range predictions {
		if p.Access != want[p.Unit] {
			t.Errorf("%s = %s, want %s", p.Unit, p.Access, want[p.Unit])
		}
	}
}

// Only a 403 can be fixed with a permission. A 401 means Google refused the
// credential.
func TestCheckTellsARefusedCredentialFromAMissingPermission(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusForbidden:    iamPermission,
		http.StatusUnauthorized: "did not accept the credential",
	} {
		f := newFakeSecretManager(t)
		f.fail("projects/123456789/secrets/db-password:getIamPolicy", status)
		predictions, err := testConnector(f).Check(context.Background(), sdk.Request{
			Config: testConfig(), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		i := slices.IndexFunc(predictions, func(p sdk.Prediction) bool {
			return p.Unit == instance(UnitSecretAccessPolicies)
		})
		if i < 0 {
			t.Fatalf("Check predicted nothing for %s", UnitSecretAccessPolicies)
		}
		if got := predictions[i]; !strings.Contains(got.Detail, want) {
			t.Errorf("HTTP %d: %s detail = %q, want %q", status, got.Unit, got.Detail, want)
		}
	}
}

func TestCheckOnAnEmptyProjectCannotPredictPolicies(t *testing.T) {
	f := newFakeSecretManager(t)
	f.fixture.Pages = []json.RawMessage{json.RawMessage(`{}`)}
	predictions, err := testConnector(f).Check(context.Background(), sdk.Request{
		Config: testConfig(), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		if p.Unit == instance(UnitSecretAccessPolicies) && p.Access != sdk.AccessUndetermined {
			t.Errorf("%s = %s, want undetermined with no secret to probe", p.Unit, p.Access)
		}
	}
}

// A policy with no grants counts as read, so one refused policy leaves the unit
// partial, not skipped.
func TestEmptyPoliciesCountAsRead(t *testing.T) {
	f := newFakeSecretManager(t)
	f.fail("projects/123456789/secrets/db-password:getIamPolicy", http.StatusForbidden)
	got := scanProject(t, f).coverage(t, UnitSecretAccessPolicies)
	if got.Status != record.StatusPartial {
		t.Errorf("secret_access_policies = %+v, want partial", got)
	}
}

func TestThrottlingIsReported(t *testing.T) {
	f := newFakeSecretManager(t)
	f.fail("projects/acme-prod/secrets", http.StatusTooManyRequests)
	got := scanProject(t, f).coverage(t, UnitSecrets)
	if got.Status != record.StatusFailed || got.Reason != "throttled" {
		t.Errorf("secrets = %+v, want failed as throttled", got)
	}
}
