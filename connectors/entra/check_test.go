package entra

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/sdk"
)

func checkTenantAreas(t *testing.T, f *fakeGraph) map[string]sdk.Prediction {
	t.Helper()
	predictions, err := testConnector(f, new([]time.Duration)).Check(context.Background(),
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	byArea := map[string]sdk.Prediction{}
	for _, prediction := range predictions {
		byArea[prediction.Unit.Kind()] = prediction
	}
	return byArea
}

// An area is readable only if every list that a scan of it needs is, not just
// the first one.
func TestCheckProbesEveryListAnAreaNeeds(t *testing.T) {
	const principals = "/v1.0/servicePrincipals"
	tests := []struct {
		path, permission string
		areas            []string
	}{
		{principals, "Application.Read.All", []string{
			UnitServicePrincipals, UnitAppPermissions, UnitDirectoryRoles, UnitDelegatedGrants,
			UnitSignInActivity,
		}},
		{
			"/beta/roleManagement/directory/roleDefinitions", "RoleManagement.Read.Directory",
			[]string{UnitDirectoryRoles},
		},
		{
			blueprintPrincipalsPath, "AgentIdentityBlueprintPrincipal.Read.All",
			[]string{UnitAgentBlueprints},
		},
	}
	for _, tt := range tests {
		t.Run(strings.TrimPrefix(tt.path, "/"), func(t *testing.T) {
			f := newFakeGraph(t)
			f.fail(tt.path, failure{status: http.StatusForbidden})
			got := checkTenantAreas(t, f)
			for _, unit := range units() {
				prediction := got[unit.ID]
				if !slices.Contains(tt.areas, unit.ID) {
					if prediction.Access != sdk.AccessSufficient {
						t.Errorf("%s = %+v, want sufficient", unit.ID, prediction)
					}
					continue
				}
				want := "grant the application permission " + tt.permission
				if prediction.Access != sdk.AccessInsufficient || prediction.Detail != want {
					t.Errorf("%s = %+v, want insufficient: %s", unit.ID, prediction, want)
				}
			}
		})
	}
}

func TestCheckNamesEveryMissingPermissionOfAnArea(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(agentBlueprintsPath, failure{status: http.StatusForbidden})
	f.fail(blueprintPrincipalsPath, failure{status: http.StatusForbidden})
	got := checkTenantAreas(t, f)[UnitAgentBlueprints]
	want := "grant the application permission AgentIdentityBlueprint.Read.All and " +
		"AgentIdentityBlueprintPrincipal.Read.All"
	if got.Detail != want {
		t.Errorf("detail = %q, want %q", got.Detail, want)
	}
}

func TestCheckIsUndeterminedWhenALaterListFails(t *testing.T) {
	f := newFakeGraph(t)
	f.fail(blueprintPrincipalsPath, failure{status: http.StatusBadRequest})
	got := checkTenantAreas(t, f)[UnitAgentBlueprints]
	if got.Access != sdk.AccessUndetermined {
		t.Errorf("agent_blueprints = %+v, want undetermined", got)
	}
}

// Without User.Read.All, Graph lists agent users but leaves out their parent, and
// a scan of the area then fails.
func TestCheckNeedsTheParentOfAnAgentUser(t *testing.T) {
	refused := sdk.Prediction{
		Access: sdk.AccessInsufficient, Detail: "grant the application permission User.Read.All",
	}
	sufficient := sdk.Prediction{Access: sdk.AccessSufficient}
	tests := []struct {
		name  string
		users []json.RawMessage
		want  sdk.Prediction
	}{
		{"parent left out", []json.RawMessage{json.RawMessage(`{"id":"agent-user-1"}`)}, refused},
		{"parent null", []json.RawMessage{
			json.RawMessage(`{"id":"agent-user-1","identityParentId":null}`),
		}, refused},
		// A scan of an empty list completes with either permission.
		{"no agent users", nil, sufficient},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeGraph(t)
			f.fixture.Collections[agentUsersPath] = [][]json.RawMessage{tt.users}
			got := checkTenantAreas(t, f)[UnitAgentUsers]
			if got.Access != tt.want.Access || got.Detail != tt.want.Detail {
				t.Errorf("agent_users = %+v, want %s: %s", got, tt.want.Access, tt.want.Detail)
			}
		})
	}
}

// An answer that cannot be read says nothing about the permission.
func TestCheckIsUndeterminedWhenAgentUsersCannotBeDecoded(t *testing.T) {
	f := newFakeGraph(t)
	f.fixture.Collections[agentUsersPath] = [][]json.RawMessage{{
		json.RawMessage(`{"id":"agent-user-1","identityParentId":1}`),
	}}
	got := checkTenantAreas(t, f)[UnitAgentUsers]
	if got.Access != sdk.AccessUndetermined {
		t.Errorf("agent_users = %+v, want undetermined", got)
	}
}

// Check runs at the start of every scanner, so it sends a list that several
// areas need only once.
func TestCheckSendsEachRequestOnce(t *testing.T) {
	f := newFakeGraph(t)
	checkTenantAreas(t, f)
	sent := slices.Clone(f.requests)
	slices.Sort(sent)
	// 11 lists, and 4 reads of single agent objects.
	if unique := slices.Compact(slices.Clone(sent)); len(unique) != len(sent) || len(sent) != 15 {
		t.Errorf("Check sent %d requests, %d different, want 15 different:\n%s",
			len(sent), len(unique), strings.Join(sent, "\n"))
	}
}

// The API shows an area's permissions, so they must be the ones Check tries.
func TestUnitsListThePermissionsTheirProbesNeed(t *testing.T) {
	listed := map[string][]string{}
	for _, unit := range units() {
		listed[unit.ID] = slices.Sorted(slices.Values(unit.Permissions))
	}
	for _, step := range unitPlan {
		var needed []string
		for _, p := range step.probes {
			needed = append(needed, p.permission)
		}
		for _, picked := range objectReads[step.id] {
			for _, read := range picked.reads {
				if read.permission != "" {
					needed = append(needed, read.permission)
				}
			}
		}
		slices.Sort(needed)
		if needed = slices.Compact(needed); !slices.Equal(listed[step.id], needed) {
			t.Errorf("%s lists %v, but its requests need %v", step.id, listed[step.id], needed)
		}
	}
}
