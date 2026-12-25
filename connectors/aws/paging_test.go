package aws

import (
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// When one region's pages loop, the other region must still be read. The fake
// fails the test on any request but ListSecrets.
func TestRepeatedNextTokenFailsTheUnits(t *testing.T) {
	f := newFakeSecretsManager(t)
	f.loop = true
	res := scanAccount(t, f, testConfig())
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	for _, unitID := range []string{UnitSecrets, UnitSecretAccess} {
		got := res.coverage(t, unitID)
		if got.Status != record.StatusPartial || got.Reason != fetch.ReasonProviderError {
			t.Errorf("%s = %+v, want partial as %s", unitID, got, fetch.ReasonProviderError)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	want := []string{"eu-west-1/", "eu-west-1/1", "us-east-1/"}
	if len(f.listed) != len(want) {
		t.Errorf("pages read: %v, want %v", f.listed, want)
	}
	for _, page := range want {
		if n := f.listed[page]; n != 2 {
			t.Errorf("page %s was read %d times, want once per unit", page, n)
		}
	}
}
