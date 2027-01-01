package entra

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/sdk"
)

const (
	blueprintSponsors = "/v1.0/applications/app-obj-blueprint/" +
		"microsoft.graph.agentIdentityBlueprint/sponsors"
	blueprintTrusts   = "/v1.0/applications/app-obj-blueprint/federatedIdentityCredentials"
	principalSponsors = "/v1.0/servicePrincipals/sp-blueprint/" +
		"microsoft.graph.agentIdentityBlueprintPrincipal/sponsors"
	agentSponsors = "/v1.0/servicePrincipals/agent-1/microsoft.graph.agentIdentity/sponsors"
)

func wantPrediction(t *testing.T, got sdk.Prediction, access sdk.Access, detail string) {
	t.Helper()
	if got.Access != access || got.Detail != detail {
		t.Errorf("%s = %s: %q\nwant %s: %q", got.Unit, got.Access, got.Detail, access, detail)
	}
}

// A refused read of one object makes its area insufficient, as a scan cannot
// complete it, and the line names the read.
func TestCheckTriesTheReadsOfOneAgentObject(t *testing.T) {
	const granted = " cannot be read: Microsoft Graph refused them, although Microsoft names " +
		"Application.Read.All for this read and the application list could be read, so a scan " +
		"cannot complete this area; see docs/connect/entra.md"
	tests := []struct{ path, area, detail string }{
		{blueprintSponsors, UnitAgentBlueprints, "the sponsors of an agent identity blueprint" + granted},
		{
			blueprintTrusts, UnitAgentBlueprints,
			"the federated credentials of an agent identity blueprint" + granted,
		},
		{principalSponsors, UnitAgentBlueprints, "the sponsors of a blueprint principal" + granted},
		{
			agentSponsors, UnitAgentIdentities,
			"the sponsors of an agent identity cannot be read: Microsoft Graph refused them, and " +
				"Microsoft names only a write permission for this read. Ilune does not ask for " +
				"write access, so a scan cannot complete this area; see docs/connect/entra.md",
		},
	}
	for _, tt := range tests {
		t.Run(strings.TrimPrefix(tt.path, "/v1.0/"), func(t *testing.T) {
			f := newFakeGraph(t)
			f.fail(tt.path, failure{status: http.StatusForbidden})
			got := checkTenantAreas(t, f)
			wantPrediction(t, got[tt.area], sdk.AccessInsufficient, tt.detail)
			for _, unit := range units() {
				if unit.ID != tt.area {
					wantPrediction(t, got[unit.ID], sdk.AccessSufficient, "")
				}
			}
		})
	}
}

func TestCheckNamesAllRefusedReadsOfAnArea(t *testing.T) {
	f := newFakeGraph(t)
	for _, path := range []string{blueprintSponsors, blueprintTrusts, principalSponsors} {
		f.fail(path, failure{status: http.StatusForbidden})
	}
	// Without the application list, nothing shows that the permission is granted.
	f.fail("/v1.0/applications", failure{status: http.StatusForbidden})
	wantPrediction(t, checkTenantAreas(t, f)[UnitAgentBlueprints], sdk.AccessInsufficient,
		"the sponsors of an agent identity blueprint, the federated credentials of an agent "+
			"identity blueprint and the sponsors of a blueprint principal cannot be read: grant "+
			"the application permission Application.Read.All")
}

// A refused list and a refused read of one object are both named.
func TestCheckNamesARefusedListAndARefusedRead(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(blueprintPrincipalsPath, failure{status: http.StatusForbidden})
	f.fail(blueprintSponsors, failure{status: http.StatusForbidden})
	got := checkTenantAreas(t, f)[UnitAgentBlueprints]
	want := "grant the application permission AgentIdentityBlueprintPrincipal.Read.All; " +
		"the sponsors of an agent identity blueprint cannot be read: "
	if got.Access != sdk.AccessInsufficient || !strings.HasPrefix(got.Detail, want) {
		t.Errorf("agent_blueprints = %+v, want %q", got, want)
	}
}

// Nothing to read is not an error, but the line must not suggest that it was tried.
func TestCheckSaysWhatATenantWithoutAgentsCouldNotTry(t *testing.T) {
	f := newFakeGraph(t)
	for _, path := range []string{
		agentBlueprintsPath, blueprintPrincipalsPath, agentIdentitiesPath,
	} {
		f.fixture.Collections[path] = [][]json.RawMessage{{}}
	}
	got := checkTenantAreas(t, f)
	wantPrediction(t, got[UnitAgentBlueprints], sdk.AccessSufficient,
		"there is no agent identity blueprint, so reading its sponsors and federated "+
			"credentials was not tried; there is no blueprint principal, so reading its sponsors "+
			"was not tried")
	wantPrediction(t, got[UnitAgentIdentities], sdk.AccessSufficient,
		"there is no agent identity, so reading its sponsors was not tried")
	for _, request := range f.requests {
		if strings.HasSuffix(request, "/sponsors") {
			t.Errorf("Check asked for %s", request)
		}
	}
}

// Graph may send an empty page before a full one.
func TestCheckLooksFurtherForAnObject(t *testing.T) {
	agent := []json.RawMessage{json.RawMessage(`{"id":"agent-1"}`)}
	t.Run("on the second page", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fixture.Collections[agentIdentitiesPath] = [][]json.RawMessage{{}, agent}
		f.fail(agentSponsors, failure{status: http.StatusForbidden})
		got := checkTenantAreas(t, f)[UnitAgentIdentities]
		if got.Access != sdk.AccessInsufficient {
			t.Errorf("agent_identities = %+v, want insufficient", got)
		}
	})
	t.Run("not on the first five", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fixture.Collections[agentIdentitiesPath] = [][]json.RawMessage{{}, {}, {}, {}, {}, agent}
		wantPrediction(t, checkTenantAreas(t, f)[UnitAgentIdentities], sdk.AccessSufficient,
			"the first 5 pages of the list held no agent identity, so reading its sponsors was "+
				"not tried")
	})
}

// Another failure says nothing about the permission, and must not show the
// object's ID, which the request's address holds.
func TestCheckIsUndeterminedWhenAReadOfOneObjectFails(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(agentSponsors, failure{status: http.StatusBadRequest})
	wantPrediction(t, checkTenantAreas(t, f)[UnitAgentIdentities], sdk.AccessUndetermined,
		"reading the sponsors of an agent identity failed: HTTP 400")
}

type failingPath struct {
	path string
	next http.RoundTripper
}

func (p failingPath) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == p.path {
		return nil, errors.New("connection lost")
	}
	return p.next.RoundTrip(r)
}

func TestCheckLeavesTheObjectOutWhenThereIsNoAnswer(t *testing.T) {
	f := newFakeGraph(t)
	client := f.server.Client()
	client.Transport = failingPath{path: agentSponsors, next: client.Transport}
	predictions, err := testConnector(f, new([]time.Duration)).Check(context.Background(),
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: client})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	i := slices.IndexFunc(predictions, func(p sdk.Prediction) bool {
		return p.Unit.Kind() == UnitAgentIdentities
	})
	wantPrediction(t, predictions[i], sdk.AccessUndetermined,
		"reading the sponsors of an agent identity failed")
}

func TestCheckSaysWhenTheObjectWasDeleted(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(agentSponsors, failure{status: http.StatusNotFound})
	wantPrediction(t, checkTenantAreas(t, f)[UnitAgentIdentities], sdk.AccessSufficient,
		"the agent identity that was picked was deleted during the check, so reading its "+
			"sponsors was not tried")
}

// The reads made before the object was deleted were tried.
func TestCheckKeepsWhatItTriedBeforeTheObjectWasDeleted(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(blueprintTrusts, failure{status: http.StatusNotFound})
	wantPrediction(t, checkTenantAreas(t, f)[UnitAgentBlueprints], sdk.AccessSufficient,
		"the agent identity blueprint that was picked was deleted during the check, so "+
			"reading its federated credentials was not tried")
}

// A 404 for the sponsors of an object that is still there is a failure, as it
// is in a scan.
func TestCheckIsUndeterminedWhenTheObjectIsStillThere(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(agentSponsors, failure{status: http.StatusNotFound})
	object := strings.TrimSuffix(agentSponsors, "/sponsors")
	f.fixture.Objects[object] = json.RawMessage(`{"id":"agent-1"}`)
	wantPrediction(t, checkTenantAreas(t, f)[UnitAgentIdentities], sdk.AccessUndetermined,
		"reading the sponsors of an agent identity failed")
}

// An ID comes from the source, so it must not change the request's address.
func TestCheckKeepsAnOddIDInItsPlaceInTheAddress(t *testing.T) {
	f := newFakeGraph(t)
	f.fixture.Collections[agentIdentitiesPath] = [][]json.RawMessage{{
		json.RawMessage(`{"id":".."}`), json.RawMessage(`{"id":"a/b?c#d%e"}`),
	}}
	path := "/v1.0/servicePrincipals/a/b?c#d%e/microsoft.graph.agentIdentity/sponsors"
	f.fail(path, failure{status: http.StatusForbidden})
	got := checkTenantAreas(t, f)[UnitAgentIdentities]
	if got.Access != sdk.AccessInsufficient || strings.Contains(got.Detail, "c#d") {
		t.Errorf("agent_identities = %+v, want insufficient without the ID", got)
	}
}
