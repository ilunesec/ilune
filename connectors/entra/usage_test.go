package entra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// emptyCollection makes a list empty, like the sign-in reports of a tenant
// without a licence.
func (f *fakeGraph) emptyCollection(path string) {
	f.fixture.Collections[path] = [][]json.RawMessage{{}}
}

func usageRecords(res scanResult) int {
	n := 0
	for _, line := range res.lines {
		if _, ok := line.(record.Usage); ok {
			n++
		}
	}
	return n
}

// Without a licence the reports are empty, and the usage units must not say
// that nothing was used.
func TestEmptyUsageReportsAreSkippedForTheLicence(t *testing.T) {
	f := newFakeGraph(t)
	f.emptyCollection(principalActivityPath)
	res := scanTenant(t, f)
	for _, unit := range []string{UnitSignInActivity, UnitCredentialActivity} {
		got := res.coverage(t, unit)
		if got.Status != record.StatusSkipped || got.Reason != reasonLicenceRequired {
			t.Errorf("%s = %+v, want skipped for the licence", unit, got)
		}
	}
	if n := usageRecords(res); n != 0 {
		t.Errorf("%d usage records from a tenant without usage data", n)
	}
	if res.outcome != record.OutcomeCompleteWithWarnings {
		t.Errorf("outcome = %q, want complete_with_warnings: the usage units are optional", res.outcome)
	}
}

func TestUsageReportsWithRowsStayComplete(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	for _, unit := range []string{UnitSignInActivity, UnitCredentialActivity} {
		if got := res.coverage(t, unit); got.Status != record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unit, got)
		}
	}
	if usageRecords(res) == 0 {
		t.Error("no usage records from reports that have rows")
	}
}

// With no service principals, an empty report says nothing about the licence.
func TestEmptyReportWithNoPrincipalsIsComplete(t *testing.T) {
	f := newFakeGraph(t)
	f.emptyCollection(principalActivityPath)
	f.emptyCollection("/v1.0/servicePrincipals")
	res := scanTenant(t, f)
	if got := res.coverage(t, UnitSignInActivity); got.Status != record.StatusComplete {
		t.Errorf("sign_in_activity = %+v, want complete", got)
	}
}

func TestCheckFlagsUsageReportsWithoutData(t *testing.T) {
	f := newFakeGraph(t)
	f.emptyCollection(principalActivityPath)
	predictions, err := testConnector(f, new([]time.Duration)).Check(context.Background(),
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, prediction := range predictions {
		usage := prediction.Unit == instance(UnitSignInActivity) ||
			prediction.Unit == instance(UnitCredentialActivity)
		switch {
		case usage && (prediction.Access != sdk.AccessUndetermined ||
			!strings.Contains(prediction.Detail, "P1 or P2")):
			t.Errorf("%s = %+v, want undetermined naming the licence", prediction.Unit, prediction)
		case !usage && prediction.Access != sdk.AccessSufficient:
			t.Errorf("%s = %q, want sufficient", prediction.Unit, prediction.Access)
		}
	}
}

// The probe of credential_activity can pass while the sign-in report, which it
// also needs, is refused. The advice must still name the permission.
func TestCheckNamesThePermissionWhenTheUsageReportIsRefused(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(principalActivityPath, failure{status: http.StatusForbidden})
	predictions, err := testConnector(f, new([]time.Duration)).Check(context.Background(),
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	seen := 0
	for _, prediction := range predictions {
		if prediction.Unit != instance(UnitSignInActivity) &&
			prediction.Unit != instance(UnitCredentialActivity) {
			continue
		}
		seen++
		if prediction.Access != sdk.AccessInsufficient ||
			!strings.Contains(prediction.Detail, "AuditLog.Read.All") {
			t.Errorf("%s = %+v, want insufficient naming AuditLog.Read.All", prediction.Unit,
				prediction)
		}
	}
	if seen != 2 {
		t.Errorf("got %d usage predictions, want 2", seen)
	}
}

// cancelOnRead cancels the context just before the nth request for path is
// sent.
type cancelOnRead struct {
	base   http.RoundTripper
	path   string
	nth    int32
	cancel context.CancelFunc
	reads  atomic.Int32
}

func (c *cancelOnRead) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == c.path && c.reads.Add(1) == c.nth {
		c.cancel()
	}
	return c.base.RoundTrip(r)
}

// Check reads the sign-in report three times, once as a probe and once for each
// usage unit. Cancelling at the last read must stop Check, not give an
// "undetermined" prediction.
func TestCheckStopsWhenCancelledDuringTheUsageReportRead(t *testing.T) {
	f := newFakeGraph(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := *f.server.Client()
	client.Transport = &cancelOnRead{
		base: client.Transport, path: principalActivityPath, nth: 3, cancel: cancel,
	}
	predictions, err := testConnector(f, new([]time.Duration)).Check(ctx,
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: &client})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Check = %+v, %v; want context.Canceled", predictions, err)
	}
}

// recase writes a quoted value of one collection in another case.
func (f *fakeGraph) recase(collection, from, to string) {
	for _, page := range f.fixture.Collections[collection] {
		for i, item := range page {
			page[i] = bytes.ReplaceAll(item, []byte(`"`+from+`"`), []byte(`"`+to+`"`))
		}
	}
}

// Usage links to a credential only by its key, and the two come from different
// endpoints. The case of an ID must not separate them.
func TestCredentialUsageMatchesWhateverTheCaseOfTheIDs(t *testing.T) {
	const (
		report     = "/beta/reports/appCredentialSignInActivities"
		apps       = "/v1.0/applications"
		blueprints = "/v1.0/applications/microsoft.graph.agentIdentityBlueprint"
		principals = "/v1.0/servicePrincipals"
	)
	tests := map[string][][3]string{
		"mixed case in the report": {
			{report, "app-billing", "App-Billing"},
			{report, "pw-1", "PW-1"},
			{report, "sp-vendor", "Sp-Vendor"},
			{report, "sp-key-1", "SP-Key-1"},
			{report, "app-blueprint", "App-Blueprint"},
			{report, "bp-cert-1", "BP-Cert-1"},
		},
		"mixed case in the directory": {
			{apps, "app-billing", "App-Billing"},
			{apps, "pw-1", "PW-1"},
			{blueprints, "app-blueprint", "App-Blueprint"},
			{blueprints, "bp-cert-1", "BP-Cert-1"},
			{principals, "sp-vendor", "Sp-Vendor"},
			{principals, "sp-key-1", "SP-Key-1"},
		},
	}
	application := "entra-credential:app-billing/pw-1"
	principal := "entra-credential:" + testTenant + "/sp-vendor/sp-key-1"
	blueprint := "entra-credential:app-blueprint/bp-cert-1"
	// The fixture's report has no row for a blueprint's credential.
	blueprintRow := json.RawMessage(`{"appId": "app-blueprint", "keyId": "bp-cert-1",
		"credentialOrigin": "application"}`)
	for name, changes := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFakeGraph(t)
			f.fixture.Collections[report][0] = append(f.fixture.Collections[report][0], blueprintRow)
			for _, change := range changes {
				f.recase(change[0], change[1], change[2])
			}
			res := scanTenant(t, f)
			for _, key := range []string{application, principal, blueprint} {
				find[record.Credential](t, res, key)
				find[record.Usage](t, res, key)
			}
		})
	}
}
