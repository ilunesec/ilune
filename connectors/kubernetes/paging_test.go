package kubernetes

import (
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// A list that points back to a page already read must fail the unit. The fake
// fails the test on any request but a GET, which shows that the scan only
// reads.
func TestRepeatedContinueTokenFailsTheUnit(t *testing.T) {
	f := newFakeCluster(t)
	f.loop = true
	res := scanCluster(t, f)
	got := res.coverage(t, UnitServiceAccounts)
	if got.Status != record.StatusPartial || got.Reason != fetch.ReasonProviderError {
		t.Errorf("service_accounts = %+v, want partial as %s", got, fetch.ReasonProviderError)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, page := range []string{"/api/v1/serviceaccounts/", "/api/v1/serviceaccounts/1"} {
		if n := f.listed[page]; n != 1 {
			t.Errorf("page %s was read %d times, want once", page, n)
		}
	}
}
