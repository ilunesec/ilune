package entra

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

func (r scanResult) identity(t *testing.T, key string) record.Identity {
	t.Helper()
	for _, line := range r.lines {
		if identity, ok := line.(record.Identity); ok && identity.Key == key {
			return identity
		}
	}
	t.Fatalf("no identity %s in the scan", key)
	return record.Identity{}
}

func (r scanResult) instanceOf(t *testing.T, appID string) record.Relationship {
	t.Helper()
	for _, line := range r.lines {
		rel, ok := line.(record.Relationship)
		if ok && rel.Rel == record.RelInstanceOf && rel.To.Key == appKey(appID) {
			return rel
		}
	}
	t.Fatalf("no instance_of link to %s in the scan", appID)
	return record.Relationship{}
}

// An application without a service principal cannot sign in to its own tenant,
// which a clean-up review needs to see.
func TestApplicationsSayWhetherTheyHaveAServicePrincipal(t *testing.T) {
	f := newFakeGraph(t)
	orphan := json.RawMessage(`{"id":"app-obj-orphan","appId":"app-orphan",` +
		`"displayName":"orphan","passwordCredentials":[],"keyCredentials":[]}`)
	apps := f.fixture.Collections["/v1.0/applications"]
	apps[len(apps)-1] = append(apps[len(apps)-1], orphan)
	res := scanTenant(t, f)
	for key, want := range map[string]bool{appKey("app-billing"): true, appKey("app-orphan"): false} {
		if got := res.identity(t, key).Attributes["has_service_principal"]; got != want {
			t.Errorf("%s has_service_principal = %v, want %v", key, got, want)
		}
	}
}

// When the service principal list cannot be read, whether an application has
// one is unknown, so the attribute is left out rather than set to false.
func TestServicePrincipalUnknownWhenTheListFails(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/servicePrincipals", failure{status: http.StatusForbidden})
	res := scanTenant(t, f)
	if _, set := res.identity(t, appKey("app-billing")).Attributes["has_service_principal"]; set {
		t.Error("has_service_principal is set although the service principals could not be read")
	}
	if got := res.coverage(t, UnitApplications); got.Status != record.StatusComplete {
		t.Errorf("applications = %+v, want complete: its own data was read", got)
	}
	var warnings []record.Warning
	for _, line := range res.lines {
		if w, ok := line.(record.Warning); ok && w.Code == "service_principals_unreadable" {
			warnings = append(warnings, w)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Message, "has_service_principal") {
		t.Errorf("warnings = %+v, want one saying what is unknown", warnings)
	}
}

// A link to an application registered in another tenant must look different
// from a link to one that is missing from this tenant.
func TestInstanceLinksSayWhereTheApplicationIsRegistered(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	for appID, want := range map[string]string{
		"app-billing":                          "this_tenant",
		"vendor-app":                           "another_tenant",
		"00000003-0000-0000-c000-000000000000": "another_tenant",
	} {
		link := res.instanceOf(t, appID)
		if got := link.Attributes["app_defined_in"]; got != want {
			t.Errorf("%s app_defined_in = %v, want %q", appID, got, want)
		}
		if link.To.DisplayName == "" {
			t.Errorf("the link to %s carries no name", appID)
		}
	}
}

// Graph does not return accountEnabled with User.ReadBasic.All. The state must
// then be left out, not guessed.
func TestHumanOwnersCarryTheirAccountState(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	tests := []struct {
		key  string
		want record.AccountState
	}{
		{"entra-owned-by:" + testTenant + "/app-obj-billing/user-1", record.AccountEnabled},
		{"entra-sponsor:" + testTenant + "/sp-blueprint/user-2", record.AccountDisabled},
		{"entra-sponsor:" + testTenant + "/agent-1/user-1", ""},
	}
	for _, tt := range tests {
		if got := find[record.Relationship](t, res, tt.key).To.AccountState; got != tt.want {
			t.Errorf("%s: account state = %q, want %q", tt.key, got, tt.want)
		}
	}
	group := find[record.Relationship](t, res,
		"entra-sponsor:"+testTenant+"/app-obj-blueprint/group-1")
	if group.To.AccountState != "" {
		t.Errorf("group sponsor carries an account state: %+v", group.To)
	}
}
