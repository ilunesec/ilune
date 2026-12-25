package entra

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

func TestBlueprintMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))

	blueprint := res.identity(t, appKey("app-blueprint"))
	if blueprint.Kind != kindAgentBlueprint || !blueprint.Agent ||
		blueprint.Category != record.CategoryApplication ||
		blueprint.Origin != record.OriginInternal || blueprint.CreatedAt == nil {
		t.Errorf("blueprint = %+v", blueprint)
	}
	// An agent identity's credentials are on its blueprint.
	certificate := find[record.Credential](t, res, "entra-credential:app-blueprint/bp-cert-1")
	if certificate.Holder.Key != appKey("app-blueprint") ||
		certificate.Unit != instance(UnitAgentBlueprints) {
		t.Errorf("blueprint certificate = %+v", certificate)
	}
	trust := find[record.Relationship](t, res, "entra-fic:app-blueprint/fic-bp")
	if trust.Rel != record.RelFederatedWith || trust.Unit != instance(UnitAgentBlueprints) {
		t.Errorf("blueprint trust = %+v", trust)
	}
	owner := find[record.Relationship](t, res,
		"entra-owned-by:"+testTenant+"/app-obj-blueprint/user-1")
	if owner.Attributes["basis"] != "owner" || owner.To.RefKind != record.RefHuman {
		t.Errorf("blueprint owner = %+v", owner)
	}
	sponsor := find[record.Relationship](t, res,
		"entra-sponsor:"+testTenant+"/app-obj-blueprint/group-1")
	if sponsor.Rel != record.RelOwnedBy || sponsor.Attributes["basis"] != "sponsor" ||
		sponsor.To.Key != "entra-object:"+testTenant+"/group-1" ||
		sponsor.To.RefKind != record.RefGroup || sponsor.To.DisplayName != "AI platform team" {
		t.Errorf("blueprint sponsor = %+v", sponsor)
	}

	principal := res.identity(t, "entra-object:"+testTenant+"/sp-blueprint")
	if principal.Kind != kindAgentBlueprintPrincipal || !principal.Agent ||
		principal.Category != record.CategoryWorkload ||
		principal.Origin != record.OriginInternal {
		t.Errorf("blueprint principal = %+v", principal)
	}
	link := find[record.Relationship](t, res, "entra-instance:"+testTenant+"/sp-blueprint")
	if link.To.Key != appKey("app-blueprint") || link.Attributes["app_defined_in"] != "this_tenant" {
		t.Errorf("blueprint principal link = %+v", link)
	}
	find[record.Relationship](t, res, "entra-sponsor:"+testTenant+"/sp-blueprint/user-2")
}

func TestAgentIdentityMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))

	agent := res.identity(t, "entra-object:"+testTenant+"/agent-1")
	if agent.Kind != kindAgentIdentity || !agent.Agent ||
		agent.Category != record.CategoryWorkload ||
		agent.SourceState != record.SourceStateEnabled ||
		agent.Origin != record.OriginInternal || agent.CreatedAt == nil {
		t.Errorf("agent identity = %+v", agent)
	}
	link := find[record.Relationship](t, res, "entra-instance:"+testTenant+"/agent-1")
	if link.To.Key != appKey("app-blueprint") || link.To.DisplayName != "agent blueprint" ||
		link.Attributes["app_defined_in"] != "this_tenant" {
		t.Errorf("agent identity link = %+v", link)
	}
	sponsor := find[record.Relationship](t, res, "entra-sponsor:"+testTenant+"/agent-1/user-1")
	if sponsor.To.Contact != "ada@example.test" {
		t.Errorf("agent identity sponsor = %+v", sponsor)
	}
}

// The grant units must not skip agent identities, which hold grants like other
// service principals.
func TestAgentIdentityGrantsAreRecorded(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	grant := find[record.Relationship](t, res, "entra-approle-assignment:"+testTenant+"/ara-agent")
	if grant.From.Key != "entra-object:"+testTenant+"/agent-1" ||
		grant.Unit != instance(UnitAppPermissions) {
		t.Errorf("agent identity grant = %+v", grant)
	}
}

// Without the service principal list, who defined the blueprint is unknown, but
// the agent identity itself is still read in full.
func TestAgentOriginUnknownWithoutServicePrincipals(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/servicePrincipals", failure{status: http.StatusForbidden})
	res := scanTenant(t, f)
	got := res.identity(t, "entra-object:"+testTenant+"/agent-1").Origin
	if got != record.OriginUnknown {
		t.Errorf("origin = %q, want unknown", got)
	}
	link := find[record.Relationship](t, res, "entra-instance:"+testTenant+"/agent-1")
	if link.Attributes["app_defined_in"] != "unknown" {
		t.Errorf("link = %+v, want app_defined_in unknown", link)
	}
	if got := res.coverage(t, UnitAgentIdentities); got.Status != record.StatusComplete {
		t.Errorf("agent_identities = %+v, want complete", got)
	}
}

// Microsoft documents that reading sponsors needs a write permission, so Graph
// may refuse. The unit must then not say that the agent has no sponsors.
func TestRefusedSponsorsMakeTheUnitIncomplete(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/servicePrincipals/agent-1/microsoft.graph.agentIdentity/sponsors",
		failure{status: http.StatusForbidden})
	res := scanTenant(t, f)
	got := res.coverage(t, UnitAgentIdentities)
	if got.Status == record.StatusComplete || got.Reason != reasonPermissionMissing {
		t.Errorf("agent_identities = %+v, want incomplete with %s", got, reasonPermissionMissing)
	}
	if got := res.coverage(t, UnitAgentBlueprints); got.Status != record.StatusComplete {
		t.Errorf("agent_blueprints = %+v, want complete", got)
	}
}

func TestAgentUnitsSkippedWithoutPermission(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/applications/microsoft.graph.agentIdentityBlueprint",
		failure{status: http.StatusForbidden})
	f.fail("/v1.0/servicePrincipals/microsoft.graph.agentIdentity",
		failure{status: http.StatusForbidden})
	res := scanTenant(t, f)
	for _, unit := range []string{UnitAgentBlueprints, UnitAgentIdentities} {
		got := res.coverage(t, unit)
		if got.Status != record.StatusSkipped || got.Reason != reasonPermissionMissing {
			t.Errorf("%s = %+v, want skipped with %s", unit, got, reasonPermissionMissing)
		}
	}
	if res.outcome != record.OutcomeCompleteWithWarnings {
		t.Errorf("outcome = %q, want complete_with_warnings: the agent units are optional",
			res.outcome)
	}
}

func TestAgentUserMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	user := res.identity(t, "entra-object:"+testTenant+"/agent-user-1")
	if user.Kind != kindAgentUser || !user.Agent || user.Category != record.CategoryWorkload ||
		user.SourceState != record.SourceStateEnabled || user.Origin != record.OriginUnknown ||
		user.CreatedAt == nil || user.Unit != instance(UnitAgentUsers) {
		t.Errorf("agent user = %+v", user)
	}
	parent := find[record.Relationship](t, res, "entra-agent-parent:"+testTenant+"/agent-user-1")
	if parent.Rel != record.RelAuthenticatesVia || parent.From.Key != user.Key ||
		parent.To.Key != "entra-object:"+testTenant+"/agent-1" ||
		parent.To.RefKind != record.RefIdentity {
		t.Errorf("agent user parent = %+v", parent)
	}
	sponsor := find[record.Relationship](t, res, "entra-sponsor:"+testTenant+"/agent-user-1/user-2")
	if sponsor.Attributes["basis"] != "sponsor" || sponsor.To.AccountState != record.AccountDisabled {
		t.Errorf("agent user sponsor = %+v", sponsor)
	}
	if got := res.coverage(t, UnitAgentUsers); got.Status != record.StatusComplete {
		t.Errorf("agent_users = %+v, want complete", got)
	}
}

// Every agent user has a parent. If Graph leaves it out, the unit must not say
// that the user has none.
func TestAgentUserWithoutItsParentMakesTheUnitIncomplete(t *testing.T) {
	f := newFakeGraph(t)
	f.fixture.Collections["/v1.0/users/microsoft.graph.agentUser"] = [][]json.RawMessage{{
		json.RawMessage(`{"id":"agent-user-1","displayName":"agent user"}`),
	}}
	res := scanTenant(t, f)
	got := res.coverage(t, UnitAgentUsers)
	if got.Status == record.StatusComplete {
		t.Errorf("agent_users = %+v, want incomplete", got)
	}
	if !strings.Contains(res.raw, "User.Read.All") {
		t.Error("the scan does not name the permission that returns the parent")
	}
}
