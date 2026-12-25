package entra

import (
	"testing"

	"github.com/ilunesec/ilune/record"
)

// A next link that points back to a page already read must fail the unit. The
// fake fails the test on any request but a GET, which shows that the scan only
// reads.
func TestRepeatedNextLinkFailsTheUnit(t *testing.T) {
	tests := []struct {
		name, path, link, unit string
		requests               int
	}{
		// The second page of applications links to itself.
		{"link to the current page", "/v1.0/applications", "?page=1", UnitApplications, 2},
		// The only page of grants links back to itself.
		{"link to the first page", "/v1.0/oauth2PermissionGrants", "", UnitDelegatedGrants, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeGraph(t)
			f.nextLink[tt.path] = f.server.URL + tt.path + tt.link
			res := scanTenant(t, f)
			got := res.coverage(t, tt.unit)
			if got.Status != record.StatusPartial || got.Reason != "provider_error" {
				t.Errorf("%s = %+v, want partial as provider_error", tt.unit, got)
			}
			if n := f.count("GET " + tt.path); n != tt.requests {
				t.Errorf("%s was requested %d times, want %d", tt.path, n, tt.requests)
			}
		})
	}
}

// count returns how often the fake got a request, such as "GET
// /v1.0/applications".
func (f *fakeGraph) count(request string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, seen := range f.requests {
		if seen == request {
			n++
		}
	}
	return n
}
