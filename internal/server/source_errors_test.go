package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type refusedField struct {
	Field  string       `json:"field"`
	Detail string       `json:"detail"`
	Source *namedSource `json:"source,omitempty"`
}

type namedSource struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// refusal reads the problem of a refused request.
func refusal(t *testing.T, res response) (detail string, fields []refusedField) {
	t.Helper()
	var problem struct {
		Detail string         `json:"detail"`
		Errors []refusedField `json:"errors"`
	}
	if err := json.Unmarshal([]byte(res.raw), &problem); err != nil {
		t.Fatalf("read the problem %s: %v", res.raw, err)
	}
	return problem.Detail, problem.Errors
}

func newSource(name string, config map[string]string) map[string]any {
	return map[string]any{"name": name, "integration": "fake", "config": config}
}

// A refused source says which field each problem is about and, for a conflict,
// which source holds the name or reads the system. The detail stays one text.
func TestRefusedSourceNamesItsFields(t *testing.T) {
	f := newInventoryFixture(t)
	existing := &namedSource{ID: f.source, Name: "tenant-one"}
	nameTaken := refusedField{
		Field: "name", Detail: `a source named "tenant-one" already exists`, Source: existing,
	}
	systemTaken := refusedField{
		Field: "tenant_id", Detail: `source "tenant-one" already covers this system`, Source: existing,
	}
	badName := refusedField{
		Field: "name", Detail: "name is required and must be at most 200 characters",
	}
	required := refusedField{Field: "tenant_id", Detail: "tenant_id is required (the tenant)"}
	undeclared := refusedField{
		Field: "secret", Detail: `secret is not a setting of integration "fake"`,
	}
	tests := []struct {
		what   string
		body   map[string]any
		detail string
		fields []refusedField
	}{
		{
			"name taken", newSource("tenant-one", map[string]string{"tenant_id": "other"}),
			nameTaken.Detail,
			[]refusedField{nameTaken},
		},
		{
			"system taken", newSource("second", map[string]string{"tenant_id": "tenant-1"}),
			systemTaken.Detail,
			[]refusedField{systemTaken},
		},
		{
			"both taken", newSource("tenant-one", map[string]string{"tenant_id": "tenant-1"}),
			systemTaken.Detail,
			[]refusedField{systemTaken, nameTaken},
		},
		{
			"no name", newSource(" ", map[string]string{"tenant_id": "other"}),
			badName.Detail,
			[]refusedField{badName},
		},
		{
			"name too long", newSource(strings.Repeat("n", 201), nil),
			badName.Detail,
			[]refusedField{badName},
		},
		{
			"settings", newSource("second", map[string]string{"secret": "x"}),
			required.Detail + "; " + undeclared.Detail,
			[]refusedField{required, undeclared},
		},
	}
	for _, tt := range tests {
		res := f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken, tt.body)
		detail, fields := refusal(t, res)
		if detail != tt.detail {
			t.Errorf("%s: detail = %q, want %q", tt.what, detail, tt.detail)
		}
		if !reflect.DeepEqual(fields, tt.fields) {
			t.Errorf("%s: errors in %s, want %+v", tt.what, res.raw, tt.fields)
		}
	}
}

// When only the unique index catches a taken name, the other source cannot be
// read any more, so the error names the field without a source.
func TestConcurrentSourceNameIsRefusedOnItsField(t *testing.T) {
	f := newInventoryFixture(t)
	ctx := context.Background()
	tx, err := testConnection(t).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // A no-op after Commit.
	workspace := f.access.Workspace
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, workspace.String())
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO sources (workspace_id, name, integration, config)
			VALUES ($1, 'second', 'fake', '{"tenant_id": "tenant-7"}')`, workspace)
	}
	if err != nil {
		t.Fatalf("hold the name: %v", err)
	}
	done := make(chan response, 1)
	go func() {
		done <- f.call(http.MethodPost, "/api/v1/sources", aliceToken,
			newSource("second", map[string]string{"tenant_id": "tenant-6"}))
	}()
	waitForBlockedInsert(t, tx)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	res := <-done
	_, fields := refusal(t, res)
	want := []refusedField{{Field: "name", Detail: `a source named "second" already exists`}}
	if res.status != http.StatusBadRequest || !reflect.DeepEqual(fields, want) {
		t.Errorf("second source = %d %s, want 400 with %+v", res.status, res.raw, want)
	}
}
