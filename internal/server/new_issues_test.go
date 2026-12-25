package server_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

func newIssues(t *testing.T, f *inventoryFixture, key string) any {
	t.Helper()
	issues, _ := identityByKey(t, f.get("/api/v1/identities"), key)["issues"].(map[string]any)
	return issues["new"]
}

// An issue is new only in the scan that first finds it.
func TestNewIssuesSinceTheLastScan(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	if got := newIssues(t, f, "fake:2"); got != float64(2) {
		t.Errorf("payroll's new issues after the first scan = %v, want 2", got)
	}
	f.uploadAttention()
	if got := newIssues(t, f, "fake:2"); got != float64(0) {
		t.Errorf("payroll's new issues after an unchanged scan = %v, want 0", got)
	}
	recent := f.clock.Add(-24 * time.Hour)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "payroll"), app(3, "archive"), app(4, "Cache"), app(5, "Docs"),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(3, "fake:bob", record.AccountDisabled),
		humanOwner(4, "fake:alice", record.AccountEnabled),
		humanOwner(5, "fake:alice", record.AccountEnabled),
		secretHeldBy(1, 1, "2026-10-20T00:00:00Z"), secretHeldBy(4, 4, "2026-09-01T00:00:00Z"),
		secretHeldBy(5, 5, "2026-09-01T00:00:00Z"),
		usedAt(1, &recent), usedAt(4, &recent),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	docs, _ := identityByKey(t, f.get("/api/v1/identities"), "fake:5")["issues"].(map[string]any)
	if docs["new"] != float64(1) || docs["count"] != float64(1) {
		t.Errorf("Docs after its secret expired = %v, want 1 issue, new", docs)
	}
	if got := newIssues(t, f, "fake:4"); got != float64(0) {
		t.Errorf("Cache's long-standing issue is new: %v", got)
	}
}

// first_seen_after keeps findings first seen at or after the time.
func TestFindingsFirstSeenAfter(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	count := func(query string) int {
		page := f.get("/api/v1/findings?state=open&" + query).body
		findings, _ := page["findings"].([]any)
		return len(findings)
	}
	all := count("")
	if all == 0 {
		t.Fatal("the fixture has no open findings")
	}
	past := url.QueryEscape(time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	future := url.QueryEscape(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	if got := count("first_seen_after=" + past); got != all {
		t.Errorf("first seen in the last hour = %d, want all %d", got, all)
	}
	if got := count("first_seen_after=" + future); got != 0 {
		t.Errorf("first seen after an hour from now = %d, want none", got)
	}
	// A finding that was first seen exactly at that time is kept.
	page := f.get("/api/v1/findings?state=open").body
	findings, _ := page["findings"].([]any)
	latest := ""
	for _, item := range findings {
		finding, _ := item.(map[string]any)
		if seen, _ := finding["first_seen"].(string); seen > latest {
			latest = seen
		}
	}
	if got := count("first_seen_after=" + url.QueryEscape(latest)); got == 0 {
		t.Errorf("first seen at or after %s = none, want the finding first seen then", latest)
	}
}
