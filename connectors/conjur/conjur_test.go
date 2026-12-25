package conjur

import (
	"bufio"
	"bytes"
	"context"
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

// testConnector asks for one resource per page, so every list spans pages.
func testConnector() *Connector {
	return &Connector{pageSize: 1, sleep: func(context.Context, time.Duration) error { return nil }}
}

func testConfig(f *fakeConjur) map[string]string {
	return map[string]string{configURL: f.server.URL + "/api", configAccount: "myorg"}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanAccount(t *testing.T, f *fakeConjur) scanResult {
	t.Helper()
	return scanWith(t, f, testConnector())
}

func scanWith(t *testing.T, f *fakeConjur, connector *Connector) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	_, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: connector, Config: testConfig(f), HTTP: f.server.Client(),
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
	f := newFakeConjur(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}

func TestScanReadsHostsVariablesAndHostPermissions(t *testing.T) {
	res := scanAccount(t, newFakeConjur(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("an annotation reached the output")
	}
	for _, unit := range []string{UnitHosts, UnitVariables, UnitVariablePermissions} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	var hosts, entries, grants []string
	for _, line := range res.lines {
		switch typed := line.(type) {
		case record.Identity:
			hosts = append(hosts, typed.DisplayName)
		case record.SecretEntry:
			entries = append(entries, typed.DisplayName+" "+typed.Expiry+" "+typed.Store.DisplayName)
		case record.Relationship:
			grants = append(grants, typed.From.Key+" "+
				typed.Attributes["grant"].(map[string]any)["display_name"].(string)+" "+
				fmt.Sprint(typed.Attributes["privileged"]))
		}
	}
	slices.Sort(hosts)
	slices.Sort(entries)
	slices.Sort(grants)
	check := func(what string, got, want []string) {
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	check("hosts", hosts, []string{"apps/billing", "ci/deployer"})
	check("variables", entries, []string{
		"apps/db-password 2027-01-01T00:00:00Z apps", "ci/registry-token none ci",
	})
	check("grants", grants, []string{
		"conjur-host:127.0.0.1/myorg:host:apps/billing execute true",
		"conjur-host:127.0.0.1/myorg:host:apps/billing read false",
		"conjur-host:127.0.0.1/myorg:host:ci/deployer read false",
	})
}

func TestRefusedListsAreReported(t *testing.T) {
	f := newFakeConjur(t)
	f.fail("variable", http.StatusForbidden)
	res := scanAccount(t, f)
	for _, unit := range []string{UnitVariables, UnitVariablePermissions} {
		if got := res.coverage(t, unit).Status; got != record.StatusSkipped {
			t.Errorf("%s = %s, want skipped", unit, got)
		}
	}
	if got := res.coverage(t, UnitHosts).Status; got != record.StatusComplete {
		t.Errorf("hosts = %s, want complete", got)
	}
}

func TestThrottlingIsReported(t *testing.T) {
	f := newFakeConjur(t)
	f.fail("host", http.StatusTooManyRequests)
	if got := scanAccount(t, f).coverage(t, UnitHosts); got.Reason != "throttled" {
		t.Errorf("hosts = %+v, want throttled", got)
	}
}

func TestConfigIsChecked(t *testing.T) {
	for _, config := range []map[string]string{
		{configURL: "http://conjur.example.test", configAccount: "myorg"},
		{configURL: "https://conjur.example.test", configAccount: "my org"},
	} {
		_, err := testConnector().newScan(context.Background(), sdk.Request{Config: config})
		if err == nil {
			t.Errorf("config %v was accepted", config)
		}
	}
}

func TestCheckPredictsEachUnit(t *testing.T) {
	f := newFakeConjur(t)
	f.fail("variable", http.StatusForbidden)
	predictions, err := testConnector().Check(context.Background(), sdk.Request{
		Config: testConfig(f), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		want := sdk.AccessInsufficient
		if p.Unit == instance(UnitHosts) {
			want = sdk.AccessSufficient
		}
		if p.Access != want {
			t.Errorf("%s = %s, want %s", p.Unit, p.Access, want)
		}
	}
}

// Only a 403 can be fixed with a permit. A 401 means Conjur refused the access
// token.
func TestCheckTellsARefusedCredentialFromAMissingPermission(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusForbidden:    "permit Ilune's host read",
		http.StatusUnauthorized: "did not accept the access token",
	} {
		f := newFakeConjur(t)
		f.fail("variable", status)
		predictions, err := testConnector().Check(context.Background(), sdk.Request{
			Config: testConfig(f), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		for _, p := range predictions {
			if p.Unit != instance(UnitHosts) && !strings.Contains(p.Detail, want) {
				t.Errorf("HTTP %d: %s detail = %q, want %q", status, p.Unit, p.Detail, want)
			}
		}
	}
}

func TestMissingCreationTimeStaysUnset(t *testing.T) {
	res := scanAccount(t, newFakeConjur(t))
	for _, line := range res.lines {
		identity, ok := line.(record.Identity)
		if !ok {
			continue
		}
		if unset := identity.CreatedAt == nil; unset != (identity.DisplayName == "apps/billing") {
			t.Errorf("%s created_at = %v; only apps/billing has none", identity.DisplayName,
				identity.CreatedAt)
		}
	}
}

// Conjur limits the page size, so a short page does not mean that the list has
// ended.
func TestAServerThatCapsPagesStillListsEverything(t *testing.T) {
	f := newFakeConjur(t)
	f.pageCap = 1
	connector := testConnector()
	connector.pageSize = maxPageSize
	res := scanWith(t, f, connector)
	hosts := 0
	for _, line := range res.lines {
		if identity, ok := line.(record.Identity); ok && identity.Unit == instance(UnitHosts) {
			hosts++
		}
	}
	if hosts != 2 {
		t.Errorf("recorded %d hosts, want both", hosts)
	}
	if got := res.coverage(t, UnitHosts); got.Status != record.StatusComplete {
		t.Errorf("hosts = %+v, want complete", got)
	}
}

func TestARepeatedPageFailsTheUnit(t *testing.T) {
	f := newFakeConjur(t)
	f.ignoreOffset = true
	res := scanAccount(t, f)
	if got := res.coverage(t, UnitHosts); got.Status == record.StatusComplete {
		t.Errorf("hosts = %+v, want not complete", got)
	}
}
