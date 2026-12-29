package azure

import (
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// A unit that had already read records stays partial, and the others fail. The
// fake fails the test on any request but a GET, which shows that the scan only
// reads.
func TestRepeatedNextLinkFailsTheUnit(t *testing.T) {
	tests := []struct {
		name, path, unit string
		want             record.Status
	}{
		// The second page of billing-kv's secrets links to itself.
		{"vault list of two pages", "/secrets", UnitSecrets, record.StatusPartial},
		// Each vault has one page of keys, which links back to itself.
		{"vault list of one page", "/keys", UnitKeys, record.StatusPartial},
		{
			"resource manager list",
			"/subscriptions/" + testSubscription + "/resources",
			UnitResourceIdentities, record.StatusPartial,
		},
		{
			"key vault list",
			"/subscriptions/" + testSubscription + "/providers/Microsoft.KeyVault/vaults",
			UnitVaults, record.StatusFailed,
		},
		{"subscription list", "/subscriptions", UnitSubscriptions, record.StatusFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAzure(t)
			f.loop(tt.path)
			res := scanSubscription(t, f)
			got := res.coverageOf(t, vaultOrSub(tt.unit, "billing-kv"))
			if got.Status != tt.want || got.Reason != "provider_error" {
				t.Errorf("%s = %+v, want %s as provider_error", tt.unit, got, tt.want)
			}
			if twice := f.servedTwice(tt.path); len(twice) > 0 {
				t.Errorf("pages read twice: %v", twice)
			}
		})
	}
}

func TestNextLinkBackToTheFirstResourceManagerPageFailsTheUnit(t *testing.T) {
	f := newFakeAzure(t)
	path := "/subscriptions/" + emptySubscription + "/resources"
	f.loop(path)
	res := scanSubscription(t, f)
	trailer, ok := res.lines[len(res.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	want := instanceOf(UnitResourceIdentities, emptySubscription)
	var got record.Assertion
	for _, assertion := range trailer.Coverage {
		if assertion.Unit == want {
			got = assertion
		}
	}
	if got.Status != record.StatusFailed || got.Reason != "provider_error" {
		t.Errorf("%s = %+v, want failed as provider_error", want, got)
	}
	if twice := f.servedTwice(path); len(twice) > 0 {
		t.Errorf("pages read twice: %v", twice)
	}
}

func TestRepeatedNextLinkLeavesOtherUnitsComplete(t *testing.T) {
	f := newFakeAzure(t)
	f.loop("/secrets")
	res := scanSubscription(t, f)
	for _, unitID := range []string{UnitKeys, UnitCertificates, UnitRoleAssignments} {
		if got := res.coverageOf(t, vaultOrSub(unitID, "billing-kv")); got.Status !=
			record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unitID, got)
		}
	}
}

// The warning must not show the next link, which holds the source's $skiptoken.
func TestRepeatedNextLinkWarningOmitsTheLink(t *testing.T) {
	f := newFakeAzure(t)
	f.loop("/secrets")
	res := scanSubscription(t, f)
	var found bool
	for _, line := range res.lines {
		w, ok := line.(record.Warning)
		if !ok || !strings.Contains(w.Message, "loop") {
			continue
		}
		found = true
		if !strings.Contains(w.Message, "/secrets: page ") || strings.Contains(w.Message, "?") {
			t.Errorf("warning %q: want the list and the page, without the link", w.Message)
		}
	}
	if !found {
		t.Error("no warning says a secrets list loops")
	}
}

// Check only needs to know whether a list is readable, so it reads no further
// than the first page.
func TestCheckReadsOnePageOfAList(t *testing.T) {
	tests := []struct{ unit, path string }{
		{UnitRoleAssignments, roleAssignmentsPath},
		{
			UnitResourceIdentities,
			"/subscriptions/" + testSubscription + "/resources",
		},
		{
			UnitStorageAccounts,
			"/subscriptions/" + testSubscription + "/providers/Microsoft.Storage/storageAccounts",
		},
	}
	for _, tt := range tests {
		t.Run(tt.unit, func(t *testing.T) {
			f := newFakeAzure(t)
			got := checkUnit(t, f, instanceOf(tt.unit, testSubscription))
			if got.Access != sdk.AccessSufficient {
				t.Fatalf("%s = %+v, want sufficient", tt.unit, got)
			}
			var pages []string
			for page := range f.served {
				if strings.Contains(page, tt.path+"?") {
					pages = append(pages, page)
				}
			}
			if len(pages) != 1 {
				t.Errorf("Check read %d pages of %s, want 1: %v", len(pages), tt.path, pages)
			}
		})
	}
}
