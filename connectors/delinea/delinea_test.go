package delinea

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

func testConnector() *Connector {
	return &Connector{
		now:   func() time.Time { return time.Date(2026, 10, 21, 15, 30, 0, 0, time.UTC) },
		sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func testConfig(f *fakeSecretServer) map[string]string {
	return map[string]string{configURL: f.server.URL + "/SecretServer/"}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanInstance(t *testing.T, f *fakeSecretServer) scanResult {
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

func TestConformance(t *testing.T) {
	f := newFakeSecretServer(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}

func TestScanReadsTheInstance(t *testing.T) {
	res := scanInstance(t, newFakeSecretServer(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") ||
		strings.Contains(res.raw, `"ada"`) {
		t.Fatal("a field value, an email or a person reached the output")
	}
	for _, unit := range []string{UnitSecrets, UnitApplicationAccounts, UnitAccountUsage} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	var entries, accounts, usage []string
	for _, line := range res.lines {
		switch typed := line.(type) {
		case record.SecretEntry:
			entries = append(entries, typed.DisplayName+" "+string(typed.State)+" "+typed.Expiry+" "+
				typed.Store.DisplayName)
		case record.Identity:
			accounts = append(accounts, typed.DisplayName+" "+string(typed.SourceState))
		case record.Usage:
			used := "never"
			if typed.LastUsedAt != nil {
				used = typed.LastUsedAt.Format(time.RFC3339)
			}
			usage = append(usage, typed.Key+" "+used)
		}
	}
	slices.Sort(entries)
	slices.Sort(accounts)
	slices.Sort(usage)
	check := func(what string, got, want []string) {
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	check("secrets", entries, []string{
		`old-ftp inactive none \Legacy`, `prod-db active 2026-10-31T00:00:00Z \Prod\Databases`,
	})
	check("accounts", accounts, []string{"app-billing enabled", "app-retired disabled"})
	check("usage", usage, []string{
		"delinea-user:127.0.0.1/5 2026-10-20T08:00:00Z", "delinea-user:127.0.0.1/7 never",
	})
}

func TestRefusalsAreReported(t *testing.T) {
	f := newFakeSecretServer(t)
	f.fail("/users", http.StatusForbidden)
	f.fail("/secrets", http.StatusTooManyRequests)
	res := scanInstance(t, f)
	if got := res.coverage(t, UnitApplicationAccounts); got.Status != record.StatusSkipped {
		t.Errorf("application_accounts = %+v, want skipped", got)
	}
	if got := res.coverage(t, UnitSecrets); got.Reason != "throttled" {
		t.Errorf("secrets = %+v, want throttled", got)
	}
}

func TestPagingThatDoesNotAdvanceIsNotComplete(t *testing.T) {
	f := newFakeSecretServer(t)
	stuck := json.RawMessage(`{"records":[],"hasNext":true,"nextSkip":0}`)
	f.fixture["/secrets"] = []json.RawMessage{stuck}
	if got := scanInstance(t, f).coverage(t, UnitSecrets); got.Status == record.StatusComplete {
		t.Errorf("secrets = %+v, want a failure when paging does not advance", got)
	}
}

func TestURLIsChecked(t *testing.T) {
	_, err := testConnector().newScan(context.Background(),
		sdk.Request{Config: map[string]string{configURL: "http://ss.example.test"}})
	if err == nil {
		t.Error("a plain http address was accepted")
	}
}

func TestCheckPredictsEachUnit(t *testing.T) {
	f := newFakeSecretServer(t)
	f.fail("/users", http.StatusForbidden)
	predictions, err := testConnector().Check(context.Background(), sdk.Request{
		Config: testConfig(f), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		want := sdk.AccessInsufficient
		if p.Unit == instance(UnitSecrets) {
			want = sdk.AccessSufficient
		}
		if p.Access != want {
			t.Errorf("%s = %s, want %s", p.Unit, p.Access, want)
		}
	}
}

// Only a 403 can be fixed with a role permission. A 401 means Secret Server
// refused the access token.
func TestCheckTellsARefusedCredentialFromAMissingPermission(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusForbidden:    viewUsersPermission,
		http.StatusUnauthorized: "did not accept the access token",
	} {
		f := newFakeSecretServer(t)
		f.fail("/users", status)
		predictions, err := testConnector().Check(context.Background(), sdk.Request{
			Config: testConfig(f), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		for _, p := range predictions {
			if p.Unit != instance(UnitSecrets) && !strings.Contains(p.Detail, want) {
				t.Errorf("HTTP %d: %s detail = %q, want %q", status, p.Unit, p.Detail, want)
			}
		}
	}
}
