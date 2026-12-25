package gcp

import (
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// A list that points back to a page already read must fail its units. The fake
// fails the test on any request but a GET, which shows that the scan only
// reads.
func TestRepeatedPageTokenFailsTheUnits(t *testing.T) {
	f := newFakeSecretManager(t)
	f.loop = true
	res := scanProject(t, f)
	for _, unitID := range []string{UnitSecrets, UnitSecretAccessPolicies} {
		got := res.coverage(t, unitID)
		if got.Status != record.StatusPartial || got.Reason != fetch.ReasonProviderError {
			t.Errorf("%s = %+v, want partial as %s", unitID, got, fetch.ReasonProviderError)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.listed) != 2 {
		t.Errorf("pages read: %v, want the first page and page-2", f.listed)
	}
	for token, n := range f.listed {
		if n != 2 {
			t.Errorf("page %q was read %d times, want once per unit", token, n)
		}
	}
}
