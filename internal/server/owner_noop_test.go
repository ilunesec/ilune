package server_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// breakEvaluation makes evaluating findings fail, by giving the source an
// integration that Ilune does not have. Any owner change that evaluates then
// gets 500.
func breakEvaluation(t *testing.T, f *inventoryFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := testConnection(t).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT set_config('ilune.workspace_id', $1, true)",
		f.access.Workspace.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE sources SET integration = 'gone' WHERE id = $1",
		f.source); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// Assigning the same owner again changes nothing. There is no audit event and
// no evaluation.
func TestARepeatedOwnerAssignmentChangesNothing(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Orphan"), app(2, "Owned"), humanOwner(2, "fake:alice", record.AccountEnabled),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	owners := "/api/v1/objects/" + f.objectID("fake:1") + "/owners"
	f.expect(http.StatusOK, http.MethodPost, owners, aliceToken, map[string]any{"key": "fake:alice"})
	breakEvaluation(t, f)
	again := f.expect(http.StatusOK, http.MethodPost, owners, aliceToken,
		map[string]any{"key": "fake:alice"})
	if len(again.list) != 1 {
		t.Errorf("owners after the repeat = %s, want Alice once", again.raw)
	}
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if n := strings.Count(audit.raw, `"owner.assigned"`); n != 1 {
		t.Errorf("owner.assigned events = %d, want 1: %s", n, audit.raw)
	}
	// A real removal does evaluate, so it is refused and says which integration is missing.
	refused := f.expect(http.StatusConflict, http.MethodDelete, owners+"?key=fake:alice",
		aliceToken, nil)
	if !strings.Contains(refused.raw, `does not have integration \"gone\"`) {
		t.Errorf("refusal = %s, want the missing integration named", refused.raw)
	}
}

// Assigning an existing owner again is not an error, even after no source names
// them.
func TestARepeatedAssignmentOfSomeoneNoSourceNamesChangesNothing(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Orphan"), app(2, "Owned"), humanOwner(2, "fake:alice", record.AccountEnabled),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	owners := "/api/v1/objects/" + f.objectID("fake:1") + "/owners"
	f.expect(http.StatusOK, http.MethodPost, owners, aliceToken, map[string]any{"key": "fake:alice"})
	f.upload(f.stream([]record.Line{app(1, "Orphan"), app(2, "Owned")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	people := f.expect(http.StatusOK, http.MethodGet, "/api/v1/people?q=ali", aliceToken, nil)
	if len(people.list) != 0 {
		t.Fatalf("people = %s, want nobody once no source names Alice", people.raw)
	}
	again := f.expect(http.StatusOK, http.MethodPost, owners, aliceToken,
		map[string]any{"key": "fake:alice"})
	if len(again.list) != 1 {
		t.Errorf("owners after the repeat = %s, want Alice once", again.raw)
	}
}
