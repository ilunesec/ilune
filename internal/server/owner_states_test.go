package server_test

import (
	"net/http"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// ownerStatesUnread reads the field from the source's health and report coverage, which must agree.
func (f *inventoryFixture) ownerStatesUnread() bool {
	f.t.Helper()
	first := func(body map[string]any, field string) bool {
		sources, _ := body[field].([]any)
		if len(sources) != 1 {
			f.t.Fatalf("%s = %v, want one source", field, sources)
		}
		source, _ := sources[0].(map[string]any)
		unread, _ := source["owner_states_unread"].(bool)
		return unread
	}
	health := first(f.get("/api/v1/health").body, "sources")
	report := first(f.get("/api/v1/reports/stale_and_orphaned").body, "coverage")
	if health != report {
		f.t.Fatalf("owner_states_unread: health %t, report %t", health, report)
	}
	return health
}

// A source's latest scan with human owners says whether their account states were read.
func TestOwnerStatesUnread(t *testing.T) {
	f := newInventoryFixture(t)
	scan := func(owners ...record.AccountState) {
		lines := []record.Line{app(1, "Billing")}
		for n, state := range owners {
			lines = append(lines, humanOwner(1, []string{"fake:alice", "fake:bo"}[n], state))
		}
		f.upload(f.stream(lines, record.StatusComplete, "tenant-1"), http.StatusCreated)
	}
	steps := []struct {
		name   string
		owners []record.AccountState
		want   bool
	}{
		{"no owner yet", nil, false},
		{"no state read", []record.AccountState{"", ""}, true},
		{"a scan without human owners keeps the answer", nil, true},
		{"one state read", []record.AccountState{record.AccountEnabled, ""}, false},
	}
	for _, step := range steps {
		scan(step.owners...)
		if got := f.ownerStatesUnread(); got != step.want {
			t.Errorf("%s: owner_states_unread = %t, want %t", step.name, got, step.want)
		}
	}
}
