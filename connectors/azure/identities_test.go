package azure

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

const resourcesPath = "/subscriptions/" + testSubscription + "/resources"

func TestResourcesLinkTheIdentitiesTheyRunAs(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	if got := res.coverage(t, UnitResourceIdentities); got.Status != record.StatusComplete {
		t.Fatalf("resource_identities = %+v, want complete", got)
	}
	group := "/subscriptions/" + testSubscription + "/resourcegroups/workload/providers/"
	uami := "dddddddd-0000-0000-0000-000000000001"
	type link struct{ from, to, assignment, kind string }
	want := []link{
		{
			"dddddddd-0000-0000-0000-000000000002", "microsoft.compute/virtualmachines/tb-vm",
			"system", "microsoft.compute/virtualmachines",
		},
		{uami, "microsoft.compute/virtualmachines/tb-vm", "user", "microsoft.compute/virtualmachines"},
		{uami, "microsoft.web/sites/tb-web", "user", "microsoft.web/sites"},
		{
			"dddddddd-0000-0000-0000-000000000003", "microsoft.web/sites/tb-func", "system",
			"microsoft.web/sites",
		},
	}
	var got []link
	for _, rel := range res.relationships(UnitResourceIdentities) {
		if rel.Rel != record.RelAssignedTo || rel.To.RefKind != record.RefResource ||
			rel.Key != namespaceAttachment+":"+strings.TrimPrefix(rel.To.Key, "azure-resource:")+
				"/"+strings.TrimPrefix(rel.From.Key, "entra-object:"+testTenant+"/") {
			t.Errorf("attachment = %+v", rel)
		}
		got = append(got, link{
			strings.TrimPrefix(rel.From.Key, "entra-object:"+testTenant+"/"),
			strings.TrimPrefix(rel.To.Key, "azure-resource:"+group),
			rel.Attributes["assignment"].(string), rel.Attributes["resource_type"].(string),
		})
	}
	if !slices.Equal(got, want) {
		t.Errorf("attachments:\n%v\nwant\n%v", got, want)
	}
}

// A user-assigned identity without a principal ID cannot be recorded. The unit
// must not suggest that the resource has no identity.
func TestUnkeyedUserAssignedIdentityMakesTheUnitIncomplete(t *testing.T) {
	f := newFakeAzure(t)
	f.fixture.ARM[resourcesPath+"?api-version="+resourcesAPIVersion] = [][]json.RawMessage{{
		json.RawMessage(`{"id":"/subscriptions/` + testSubscription + `/resourceGroups/w/providers/` +
			`Microsoft.Web/sites/app","name":"app","type":"Microsoft.Web/sites",` +
			`"identity":{"type":"UserAssigned","userAssignedIdentities":{"/uami":{}}}}`),
	}}
	res := scanSubscription(t, f)
	if got := res.coverage(t, UnitResourceIdentities); got.Status == record.StatusComplete {
		t.Errorf("resource_identities = %+v, want incomplete", got)
	}
	if !strings.Contains(res.raw, `"identity_unkeyed"`) {
		t.Error("no warning names the resource whose identity could not be keyed")
	}
}
