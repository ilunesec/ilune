package server_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// moveSourceTo changes the fixture's source to another integration, as it is in a database that a
// build with more connectors wrote.
func moveSourceTo(t *testing.T, f *inventoryFixture, integration string) {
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
	if _, err := tx.Exec(ctx, "UPDATE sources SET integration = $1 WHERE id = $2",
		integration, f.source); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// A source of an integration that this build lacks keeps its records. What the control plane
// cannot do for it says why.
func TestASourceOfAnExperimentalIntegrationIsKeptAndExplained(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	moveSourceTo(t, f, "vault")

	sources := f.expect(http.StatusOK, http.MethodGet, "/api/v1/sources", aliceToken, nil)
	if len(sources.list) != 1 || !strings.Contains(sources.raw, `"integration":"vault"`) {
		t.Errorf("sources = %s, want the vault source still listed", sources.raw)
	}
	identities := f.expect(http.StatusOK, http.MethodGet, "/api/v1/identities", aliceToken, nil)
	if !strings.Contains(identities.raw, "Billing") {
		t.Errorf("identities = %s, want its records still listed", identities.raw)
	}
	for _, refused := range []response{
		f.expect(http.StatusConflict, http.MethodGet,
			"/api/v1/sources/"+f.source+"/scanner-entry", aliceToken, nil),
		f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken,
			map[string]any{"name": "another", "integration": "vault", "config": map[string]any{}}),
	} {
		if !strings.Contains(refused.raw, `\"vault\" is experimental and not in this build`) {
			t.Errorf("refusal = %s, want it to say vault is experimental", refused.raw)
		}
	}
}
