package ingest_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

const unreadEntryKey = "fake:entry-a"

// entryOnlyScan uploads one entry in secrets/sub-a. unread is true if its
// inherited access was not read.
func entryOnlyScan(unread bool, scopes ...string) scan {
	s := fanoutScan([]record.Unit{"secrets/*", "subscriptions/tenant"},
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete})
	entry := fanoutEntry("secrets/sub-a", unreadEntryKey)
	entry.AccessScopes, entry.InheritedAccessUnread = scopes, unread
	s.records = append(s.records, entry)
	return s
}

func (h *harness) storedEntry(key string) (record.SecretEntry, int32) {
	h.t.Helper()
	var row db.GetRecordRow
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		source, err := q.GetSourceByName(context.Background(), h.source)
		if err != nil {
			return err
		}
		row, err = q.GetRecord(context.Background(), db.GetRecordParams{
			SourceID: source.ID, RecordType: string(record.TypeSecretEntry), Key: key,
		})
		return err
	})
	if err != nil {
		h.t.Fatalf("read entry %s: %v", key, err)
	}
	var entry record.SecretEntry
	if err := json.Unmarshal(row.Content, &entry); err != nil {
		h.t.Fatalf("decode entry %s: %v", key, err)
	}
	return entry, row.Version
}

func (h *harness) checkStored(scopes, earlier []string, unread bool) int32 {
	h.t.Helper()
	entry, version := h.storedEntry(unreadEntryKey)
	if !slices.Equal(entry.AccessScopes, scopes) ||
		!slices.Equal(entry.EarlierAccessScopes, earlier) || entry.InheritedAccessUnread != unread {
		h.t.Errorf("stored scopes %v, earlier %v, unread %v; want %v, %v, %v",
			entry.AccessScopes, entry.EarlierAccessScopes, entry.InheritedAccessUnread,
			scopes, earlier, unread)
	}
	return version
}

var (
	ownScopes = []string{unreadEntryKey, "fake:store"}
	groupA    = "fake:group-a"
	groupB    = "fake:group-b"
	groupC    = "fake:group-c"
)

func scopes(groups ...string) []string {
	return append(slices.Clone(ownScopes), groups...)
}

// If inherited access is not read, the entry keeps the scopes from the last read
// and marks them as earlier. A later full read removes the mark.
func TestUnreadEntryKeepsItsEarlierScopes(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(entryOnlyScan(false, scopes(groupA, groupB)...))
	result := h.mustUpload(entryOnlyScan(true, scopes()...))
	h.checkStored(scopes(groupA, groupB), []string{groupA, groupB}, true)
	want := []string{"changed " + unreadEntryKey + " earlier_access_scopes,inherited_access_unread"}
	if got := h.events(result.Run); !slices.Equal(got, want) {
		t.Errorf("unread run events = %v, want %v", got, want)
	}
	_, before := h.storedEntry(unreadEntryKey)
	result = h.mustUpload(entryOnlyScan(true, scopes()...))
	if got := h.events(result.Run); len(got) != 0 {
		t.Errorf("repeated unread run events = %v, want none", got)
	}
	after := h.checkStored(scopes(groupA, groupB), []string{groupA, groupB}, true)
	if after != before {
		t.Errorf("version %d after a repeated unread run, want %d", after, before)
	}
	result = h.mustUpload(entryOnlyScan(false, scopes(groupA)...))
	h.checkStored(scopes(groupA), nil, false)
	want = []string{"changed " + unreadEntryKey +
		" access_scopes,earlier_access_scopes,inherited_access_unread"}
	if got := h.events(result.Run); !slices.Equal(got, want) {
		t.Errorf("recovered run events = %v, want %v", got, want)
	}
}

// A partial read keeps the old scope order, so that access_scopes does not
// change.
func TestPartlyReadEntryKeepsItsScopeOrder(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(entryOnlyScan(false, scopes(groupA, groupB, groupC)...))
	result := h.mustUpload(entryOnlyScan(true, scopes(groupB)...))
	h.checkStored(scopes(groupA, groupB, groupC), []string{groupA, groupC}, true)
	want := []string{"changed " + unreadEntryKey + " earlier_access_scopes,inherited_access_unread"}
	if got := h.events(result.Run); !slices.Equal(got, want) {
		t.Errorf("unread run events = %v, want %v", got, want)
	}
	result = h.mustUpload(entryOnlyScan(true, scopes(groupB)...))
	if got := h.events(result.Run); len(got) != 0 {
		t.Errorf("repeated unread run events = %v, want none", got)
	}
}

// A new scope goes to its sorted place, so that the next full read gives the same
// order.
func TestNewScopeOnAnUnreadRunTakesItsSortedPlace(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(entryOnlyScan(false, scopes(groupA, groupC)...))
	h.mustUpload(entryOnlyScan(true, scopes(groupB)...))
	h.checkStored(scopes(groupA, groupB, groupC), []string{groupA, groupC}, true)
	result := h.mustUpload(entryOnlyScan(false, scopes(groupA, groupB, groupC)...))
	want := []string{"changed " + unreadEntryKey + " earlier_access_scopes,inherited_access_unread"}
	if got := h.events(result.Run); !slices.Equal(got, want) {
		t.Errorf("full read events = %v, want %v", got, want)
	}
}

// A new entry has no scopes to keep. Earlier scopes sent in the stream are not
// trusted.
func TestFirstUnreadEntryKeepsNothing(t *testing.T) {
	h := newHarness(t)
	s := entryOnlyScan(true, scopes()...)
	entry := s.records[len(s.records)-1].(record.SecretEntry)
	entry.EarlierAccessScopes = []string{"fake:store"}
	s.records[len(s.records)-1] = entry
	h.mustUpload(s)
	h.checkStored(scopes(), nil, true)
}
