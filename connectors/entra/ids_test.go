package entra

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// recaseObject writes a quoted value of one object in another case.
func (f *fakeGraph) recaseObject(path, from, to string) {
	f.fixture.Objects[path] = json.RawMessage(strings.ReplaceAll(
		string(f.fixture.Objects[path]), `"`+from+`"`, `"`+to+`"`))
}

// records returns the stream without its header and trailer, which hold the
// time.
func records(res scanResult) string {
	lines := strings.Split(strings.TrimSpace(res.raw), "\n")
	return strings.Join(lines[1:len(lines)-1], "\n")
}

// Graph does not promise that two of its lists spell an ID the same way. Each
// case changes one side of a lookup, which must not change any record.
func TestLookupsMatchWhateverTheCaseOfTheIDs(t *testing.T) {
	const (
		signIns     = "/beta/reports/servicePrincipalSignInActivities"
		definitions = "/beta/roleManagement/directory/roleDefinitions"
		assignments = "/v1.0/roleManagement/directory/roleAssignments"
		grants      = "/v1.0/oauth2PermissionGrants"
		appRoles    = "/v1.0/servicePrincipals/sp-billing/appRoleAssignments"
		agents      = "/v1.0/servicePrincipals/microsoft.graph.agentIdentity"
		principals  = "/v1.0/servicePrincipals"
		graphAppID  = microsoftGraphAppID
	)
	tests := map[string][3]string{
		"sign-in report app ID":         {signIns, "app-billing", "App-Billing"},
		"service principal app ID":      {principals, "app-billing", "App-Billing"},
		"role definition ID":            {definitions, "role-cloud-app-admin", "Role-Cloud-App-Admin"},
		"role assignment definition ID": {assignments, "role-cloud-app-admin", "Role-Cloud-App-Admin"},
		"role assignment principal ID":  {assignments, "sp-privileged", "SP-Privileged"},
		"delegated grant client ID":     {grants, "sp-billing", "SP-Billing"},
		"delegated grant resource ID":   {grants, "sp-graph", "SP-Graph"},
		"delegated grant principal ID":  {grants, "user-1", "User-1"},
		"app role ID":                   {appRoles, "role-user-read-all", "Role-User-Read-All"},
		"app role resource ID":          {appRoles, "sp-graph", "SP-Graph"},
		"agent identity's blueprint ID": {agents, "app-blueprint", "App-Blueprint"},
	}
	want := records(scanTenant(t, newFakeGraph(t)))
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFakeGraph(t)
			f.recase(change[0], change[1], change[2])
			if got := records(scanTenant(t, f)); got != want {
				t.Errorf("records changed with the case of an ID:\n%s\nwant:\n%s", got, want)
			}
		})
	}
	// The app ID of a resource selects the list of privileged permissions.
	t.Run("resource app ID", func(t *testing.T) {
		f := newFakeGraph(t)
		f.recaseObject("/v1.0/servicePrincipals/sp-graph", graphAppID, strings.ToUpper(graphAppID))
		if got := records(scanTenant(t, f)); got != want {
			t.Errorf("records changed with the case of an ID:\n%s\nwant:\n%s", got, want)
		}
	})
}

// The same administrative unit must be one resource, but the rest of the path
// keeps its spelling.
func TestDirectoryScopeKeyLowerCasesOnlyTheID(t *testing.T) {
	f := newFakeGraph(t)
	f.recase("/v1.0/roleManagement/directory/roleAssignments", "/", "/administrativeUnits/AU-1")
	res := scanTenant(t, f)
	grant := find[record.Relationship](t, res, "entra-role-assignment:"+testTenant+"/dra-1")
	if want := "entra-scope:" + testTenant + "/administrativeUnits/au-1"; grant.To.Key != want {
		t.Errorf("scope key = %q, want %q", grant.To.Key, want)
	}
}
