package gitlab

import (
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// A next link that points back to a page already read must fail the unit. The
// fake fails the test on any request but a GET, which shows that the scan only
// reads.
func TestRepeatedNextLinkFailsTheUnit(t *testing.T) {
	tests := []struct {
		name, path, unit string
	}{
		// The second page of projects links to itself.
		{"link to the current page", "/api/v4/projects", UnitCIVariables},
		// The only page of deploy keys links to itself.
		{"link to the first page", "/api/v4/deploy_keys", UnitDeployKeys},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeGitLab(t)
			f.loopPaths[tt.path] = true
			got := scanInstance(t, f).coverage(t, tt.unit)
			if got.Status != record.StatusPartial || got.Reason != fetch.ReasonProviderError {
				t.Errorf("%s = %+v, want partial as %s", tt.unit, got, fetch.ReasonProviderError)
			}
			if twice := f.servedTwice(tt.path); len(twice) > 0 {
				t.Errorf("pages read twice: %v", twice)
			}
		})
	}
}
