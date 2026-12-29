package entra

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// has reports whether the area recorded something under key. A usage record can
// share an identity's key, so the area matters.
func (r scanResult) has(unitID, key string) bool {
	return slices.ContainsFunc(r.lines, func(line record.Line) bool {
		switch typed := line.(type) {
		case record.Identity:
			return typed.Key == key && typed.Unit == instance(unitID)
		case record.Relationship:
			return typed.Key == key && typed.Unit == instance(unitID)
		default:
			return false
		}
	})
}

func (r scanResult) warnings(code string) []record.Warning {
	var warnings []record.Warning
	for _, line := range r.lines {
		if w, ok := line.(record.Warning); ok && w.Code == code {
			warnings = append(warnings, w)
		}
	}
	return warnings
}

// detailRequest is a request about one listed object. key is the object's
// record, and kept is another object's record in the same area, if it has one.
type detailRequest struct {
	name, unit, detail, object, key, kept string
}

func detailRequests() []detailRequest {
	inTenant := func(namespace, id string) string { return namespace + ":" + testTenant + "/" + id }
	object := func(id string) string { return inTenant("entra-object", id) }
	const (
		app       = "/v1.0/applications/app-obj-billing"
		sp        = "/v1.0/servicePrincipals/sp-billing"
		blueprint = "/v1.0/applications/app-obj-blueprint"
		cast      = blueprint + "/microsoft.graph.agentIdentityBlueprint"
		principal = "/v1.0/servicePrincipals/sp-blueprint/microsoft.graph.agentIdentityBlueprintPrincipal"
		agent     = "/v1.0/servicePrincipals/agent-1/microsoft.graph.agentIdentity"
		user      = "/v1.0/users/agent-user-1"
	)
	keptApp, billing := appKey("app-privileged"), appKey("app-billing")
	bp, bpPrincipal := appKey("app-blueprint"), object("sp-blueprint")
	return []detailRequest{
		{"application owners", UnitApplications, app + "/owners", app, billing, keptApp},
		{
			"application trusts", UnitApplications, app + "/federatedIdentityCredentials", app,
			billing, keptApp,
		},
		{
			"service principal owners", UnitServicePrincipals, sp + "/owners", sp,
			object("sp-billing"), object("sp-vendor"),
		},
		{
			"app role assignments", UnitAppPermissions, sp + "/appRoleAssignments", sp,
			inTenant("entra-approle-assignment", "ara-1"),
			inTenant("entra-approle-assignment", "ara-2"),
		},
		{"blueprint owners", UnitAgentBlueprints, cast + "/owners", cast, bp, bpPrincipal},
		{
			"blueprint trusts", UnitAgentBlueprints, blueprint + "/federatedIdentityCredentials", cast,
			bp, bpPrincipal,
		},
		{
			"blueprint principal sponsors", UnitAgentBlueprints, principal + "/sponsors", principal,
			bpPrincipal, bp,
		},
		{
			"agent identity sponsors", UnitAgentIdentities, agent + "/sponsors", agent,
			object("agent-1"), "",
		},
		{
			"agent user sponsors", UnitAgentUsers, user + "/sponsors", user,
			object("agent-user-1"), "",
		},
	}
}

// An object deleted after it was listed is left out. The other objects are
// still read, and the area stays complete.
func TestDeletedObjectDoesNotHideTheOthers(t *testing.T) {
	for _, tt := range detailRequests() {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeGraph(t)
			f.fail(tt.detail, failure{status: http.StatusNotFound})
			f.fail(tt.object, failure{status: http.StatusNotFound})
			res := scanTenant(t, f)
			if got := res.coverage(t, tt.unit); got.Status != record.StatusComplete {
				t.Errorf("%s = %+v, want complete", tt.unit, got)
			}
			if res.has(tt.unit, tt.key) {
				t.Errorf("%s was recorded although its object is gone", tt.key)
			}
			if tt.kept != "" && !res.has(tt.unit, tt.kept) {
				t.Errorf("%s was not recorded", tt.kept)
			}
			warnings := res.warnings("object_deleted_during_scan")
			if len(warnings) != 1 || warnings[0].Unit != instance(tt.unit) {
				t.Errorf("warnings = %+v, want one for %s", warnings, tt.unit)
			}
		})
	}
}

// A 404 for the details of an object that is still there does not prove that it
// is gone, so the area must not say it read everything.
func TestNotFoundDetailsOfAnExistingObjectPreventComplete(t *testing.T) {
	for _, tt := range detailRequests() {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeGraph(t)
			f.fail(tt.detail, failure{status: http.StatusNotFound})
			f.fixture.Objects[tt.object] = json.RawMessage(`{"id":"still-here"}`)
			got := scanTenant(t, f).coverage(t, tt.unit)
			if got.Status == record.StatusComplete || got.Status == record.StatusSkipped ||
				got.Reason != fetch.ReasonProviderError {
				t.Errorf("%s = %+v, want failed or partial with %s",
					tt.unit, got, fetch.ReasonProviderError)
			}
		})
	}
}

func TestUnreadableObjectAfterNotFoundPreventsComplete(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/applications/app-obj-billing/owners", failure{status: http.StatusNotFound})
	f.fail("/v1.0/applications/app-obj-billing", failure{status: http.StatusInternalServerError})
	got := scanTenant(t, f).coverage(t, UnitApplications)
	if got.Status == record.StatusComplete || got.Reason == reasonNotAvailable {
		t.Errorf("applications = %+v, want incomplete for the failed read", got)
	}
}

// A grant was listed, so it is still recorded when its resource is not found.
// Only what the resource alone says about it is unknown.
func TestGrantsOnAResourceThatIsNotFound(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/servicePrincipals/sp-graph", failure{status: http.StatusNotFound})
	res := scanTenant(t, f)
	for unit, grants := range map[string]int{UnitAppPermissions: 3, UnitDelegatedGrants: 2} {
		if got := res.coverage(t, unit); got.Status != record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unit, got)
		}
		warned := slices.DeleteFunc(res.warnings("grant_resource_not_found"),
			func(w record.Warning) bool { return w.Unit != instance(unit) })
		if len(warned) != 1 || warned[0].Count != grants {
			t.Errorf("%s: warnings = %+v, want one that counts %d grants", unit, warned, grants)
		}
	}
	// The service principal list still gives the resource's app ID and name.
	role := find[record.Relationship](t, res, "entra-approle-assignment:"+testTenant+"/ara-2")
	grant, _ := role.Attributes["grant"].(map[string]any)
	if grant["key"] != "entra-approle:"+microsoftGraphAppID+"/role-application-readwrite-all" {
		t.Errorf("grant = %v", role.Attributes["grant"])
	}
	if value, set := role.Attributes["privileged"]; set {
		t.Errorf("privileged = %v without the permission's name, want it left out", value)
	}
	delegated := find[record.Relationship](t, res, "entra-oauth2-grant:"+testTenant+"/grant-2")
	if delegated.Attributes["privileged"] != true || delegated.To.DisplayName != "Microsoft Graph" {
		t.Errorf("delegated grant = %+v", delegated)
	}
}

// grantOnly makes this the only app role grant of sp-billing.
func grantOnly(f *fakeGraph, appRoleID, resourceID string) {
	grant := `{"id":"ara-1","appRoleId":"` + appRoleID + `","resourceId":"` + resourceID + `"}`
	const path = "/v1.0/servicePrincipals/sp-billing/appRoleAssignments"
	f.fixture.Collections[path] = [][]json.RawMessage{{json.RawMessage(grant)}}
}

// A grant on an API without privileged permissions is not privileged, whatever
// its name. On a resource that was never listed, nothing is known.
func TestPrivilegeOfGrantsOnAResourceThatIsNotFound(t *testing.T) {
	for name, tt := range map[string]struct {
		resource   string
		privileged any
		named      bool
	}{
		"listed API without privileged permissions": {"sp-vendor", false, true},
		"never listed": {"sp-gone", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeGraph(t)
			grantOnly(f, "role-x", tt.resource)
			res := scanTenant(t, f)
			got := find[record.Relationship](t, res, "entra-approle-assignment:"+testTenant+"/ara-1")
			if got.Attributes["privileged"] != tt.privileged {
				t.Errorf("privileged = %v, want %v", got.Attributes["privileged"], tt.privileged)
			}
			if _, named := got.Attributes["grant"]; named != tt.named {
				t.Errorf("grant = %v, want set: %v", got.Attributes["grant"], tt.named)
			}
			if coverage := res.coverage(t, UnitAppPermissions); coverage.Status != record.StatusComplete {
				t.Errorf("app_permissions = %+v, want complete", coverage)
			}
		})
	}
}

// Default access has a fixed name, so it is never privileged.
func TestDefaultAccessOnAResourceThatIsNotFound(t *testing.T) {
	f := newFakeGraph(t)
	grantOnly(f, defaultAccessRoleID, "sp-gone")
	res := scanTenant(t, f)
	got := find[record.Relationship](t, res, "entra-approle-assignment:"+testTenant+"/ara-1")
	if got.Attributes["privileged"] != false {
		t.Errorf("privileged = %v, want false", got.Attributes["privileged"])
	}
}

// A resource can be found and still not have the granted role among its app
// roles. The name is then unknown, so only an API without privileged
// permissions can be judged.
func TestPrivilegeOfAnUnknownRoleOnAFoundResource(t *testing.T) {
	for name, tt := range map[string]struct {
		resource   string
		privileged any
	}{
		"API with privileged permissions":    {"sp-graph", nil},
		"API without privileged permissions": {"sp-vendor", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeGraph(t)
			const vendor = "/v1.0/servicePrincipals/sp-vendor"
			f.fixture.Objects[vendor] = json.RawMessage(`{"appId":"vendor-app","appRoles":[]}`)
			grantOnly(f, "role-x", tt.resource)
			res := scanTenant(t, f)
			got := find[record.Relationship](t, res, "entra-approle-assignment:"+testTenant+"/ara-1")
			if got.Attributes["privileged"] != tt.privileged {
				t.Errorf("privileged = %v, want %v", got.Attributes["privileged"], tt.privileged)
			}
		})
	}
}
