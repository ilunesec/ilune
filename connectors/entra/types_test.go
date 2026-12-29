package entra

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// A general list holds the base type, which Graph may or may not name, and
// derived types. Agent units read the derived types that Ilune knows. A type it
// does not know is still an application or a service principal, so it is kept.
func TestObjectsOfEveryTypeAreRecordedOnce(t *testing.T) {
	object := func(id, odataType string) json.RawMessage {
		return json.RawMessage(`{"@odata.type":"#microsoft.graph.` + odataType +
			`","id":"` + id + `","appId":"` + id + `"}`)
	}
	tests := []struct {
		unit, path, baseType, agentType string
		key                             func(id string) string
	}{
		{
			UnitApplications, "/v1.0/applications", "application", "agentIdentityBlueprint",
			func(id string) string { return appKey(guid(id)) },
		},
		{
			UnitServicePrincipals, "/v1.0/servicePrincipals", "servicePrincipal", "agentIdentity",
			func(id string) string { return "entra-object:" + testTenant + "/" + id },
		},
	}
	for _, tt := range tests {
		t.Run(tt.unit, func(t *testing.T) {
			f := newFakeGraph(t)
			// The unknown type is on two pages, so that one warning counts both.
			f.fixture.Collections[tt.path] = append(f.fixture.Collections[tt.path],
				[]json.RawMessage{
					object("named-base", tt.baseType), object("new-1", "newKind"),
					object("known-agent", tt.agentType),
				},
				[]json.RawMessage{object("new-2", "newKind")})
			res := scanTenant(t, f)

			for _, id := range []string{"named-base", "new-1", "new-2"} {
				if !res.has(tt.unit, tt.key(id)) {
					t.Errorf("%s is missing from %s", id, tt.unit)
				}
			}
			if res.has(tt.unit, tt.key("known-agent")) {
				t.Errorf("%s recorded an agent", tt.unit)
			}
			got := res.warnings("unknown_object_type")
			if len(got) != 1 || got[0].Count != 2 || got[0].Unit != instance(tt.unit) ||
				!strings.Contains(got[0].Message, "#microsoft.graph.newKind") {
				t.Errorf("warnings = %+v, want one that counts 2 newKind objects", got)
			}
			if status := res.coverage(t, tt.unit).Status; status != record.StatusComplete {
				t.Errorf("status = %s, want complete", status)
			}
		})
	}
}
