package server_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// fanoutMetadata adds a vaults area to the fake connector. The subscriptions
// area finds the vaults.
func fanoutMetadata() sdk.Metadata {
	meta := fakeMetadata()
	meta.Units = append(meta.Units,
		sdk.UnitKind{ID: "subscriptions", SubScope: "tenant", Produces: []record.Type{}},
		sdk.UnitKind{
			ID: "vaults", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions",
			Produces: []record.Type{record.TypeSecretEntry},
		},
	)
	return meta
}

func newFanoutFixture(t *testing.T) *inventoryFixture {
	t.Helper()
	f := newFixture(t)
	database := f.access.Store
	meta := fanoutMetadata()
	f.handler = mustNew(t, server.Config{
		Database: database, Access: f.access, Connectors: []sdk.Metadata{meta},
		Ingest: &ingest.Service{Store: database, Metadata: func(id string) (sdk.Metadata, bool) {
			return meta, id == meta.ID
		}},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	f.becomeAdmin()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-one", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-1"},
		})
	id, _ := created.body["id"].(string)
	return &inventoryFixture{
		fixture: f, source: id, clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC),
	}
}

// fanoutStream returns a complete scan of every area. The subscriptions list
// these vaults.
func (f *inventoryFixture) fanoutStream(vaults ...string) []byte {
	f.t.Helper()
	assertions := []record.Assertion{
		{Unit: unitApps, Status: record.StatusComplete},
		{Unit: unitActivity, Status: record.StatusComplete},
		{Unit: "subscriptions/tenant", Status: record.StatusComplete},
	}
	for _, vault := range vaults {
		assertions = append(assertions,
			record.Assertion{Unit: record.Unit("vaults/" + vault), Status: record.StatusComplete})
	}
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	lines := []record.Line{record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: "fake", Version: "1.0.0"}, Runtime: "test",
		Source:    map[string]string{"tenant_id": "tenant-1"},
		Scope:     []record.Unit{unitApps, unitActivity, "subscriptions/tenant", "vaults/*"},
		StartedAt: f.clock,
	}}
	for _, assertion := range assertions {
		lines = append(lines, record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	lines = append(lines, record.Trailer{
		Type: record.TypeTrailer, Records: map[record.Type]int{}, Coverage: assertions,
		FinishedAt: f.clock.Add(time.Minute), Outcome: record.OutcomeComplete,
	})
	for _, line := range lines {
		if err := encoder.Encode(line); err != nil {
			f.t.Fatalf("encode: %v", err)
		}
	}
	f.clock = f.clock.Add(time.Hour)
	return out.Bytes()
}

// uploadOverriding uploads data with the deletion threshold overridden.
func (f *inventoryFixture) uploadOverriding(data []byte) {
	f.t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+f.source+"/uploads?override_deletion_threshold=true",
		bytes.NewReader(data))
	request.Header.Set("Authorization", "Bearer "+aliceToken)
	request.Header.Set("Content-Type", "application/x-ndjson")
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		f.t.Fatalf("upload = %d, want 201: %s", recorder.Code, recorder.Body.String())
	}
}

// healthHeld is the held units GET /health gives the fixture's source.
func (f *inventoryFixture) healthHeld() string {
	f.t.Helper()
	sources, _ := f.get("/api/v1/health").body["sources"].([]any)
	if len(sources) != 1 {
		f.t.Fatalf("health sources = %v, want one", sources)
	}
	source, _ := sources[0].(map[string]any)
	return fmt.Sprint(source["held_units"])
}

// vaults names the vault instances numbered from up to, not including, to.
func vaults(from, to int) []string {
	var names []string
	for i := from; i < to; i++ {
		names = append(names, fmt.Sprintf("sub-%02d", i))
	}
	return names
}

// If twenty of twenty-one vaults disappear, their removal is held. Report
// coverage and GET /health show them as held, and the source stays incomplete
// until a scan overrides the deletion threshold.
func TestHeldRetirementKeepsTheSourceIncomplete(t *testing.T) {
	f := newFanoutFixture(t)
	var gone []string
	for _, vault := range vaults(1, 21) {
		gone = append(gone, "vaults/"+vault)
	}
	held := fmt.Sprint(gone)
	checks := []struct {
		name     string
		upload   func()
		complete bool
		held     string
	}{
		{"every vault listed", func() {
			f.upload(f.fanoutStream(vaults(0, 21)...), http.StatusCreated)
		}, true, "[]"},
		{"one vault listed", func() {
			f.upload(f.fanoutStream(vaults(0, 1)...), http.StatusCreated)
		}, false, held},
		{"a later complete scan of another area", func() {
			f.upload(f.activityOnly(), http.StatusCreated)
		}, false, held},
		{"the override retires them", func() {
			f.uploadOverriding(f.fanoutStream(vaults(0, 1)...))
		}, true, "[]"},
	}
	for _, check := range checks {
		check.upload()
		source, header := f.reportCoverage("privileged")
		if source["complete"] != check.complete || fmt.Sprint(source["held_units"]) != check.held ||
			fmt.Sprint(source["areas_not_read"]) != "[]" {
			t.Errorf("%s: coverage = %v, want complete %t, held %s, every area read",
				check.name, source, check.complete, check.held)
		}
		want := map[bool]string{true: "complete", false: "incomplete"}[check.complete]
		if header != want {
			t.Errorf("%s: Ilune-Report-Coverage = %q, want %q", check.name, header, want)
		}
		if got := f.healthHeld(); got != check.held {
			t.Errorf("%s: health held_units = %s, want %s", check.name, got, check.held)
		}
	}
}

// A held vault that a later complete discovery lists again is no longer held.
func TestHeldRetirementClearsWhenListedAgain(t *testing.T) {
	f := newFanoutFixture(t)
	f.upload(f.fanoutStream("sub-a"), http.StatusCreated)
	f.upload(f.fanoutStream(), http.StatusCreated)
	if got := f.healthHeld(); got != "[vaults/sub-a]" {
		t.Fatalf("health held_units = %s, want vaults/sub-a held", got)
	}
	f.upload(f.fanoutStream("sub-a"), http.StatusCreated)
	source, _ := f.reportCoverage("privileged")
	if source["complete"] != true || fmt.Sprint(source["held_units"]) != "[]" {
		t.Errorf("coverage = %v, want complete with nothing held", source)
	}
	if got := f.healthHeld(); got != "[]" {
		t.Errorf("health held_units = %s, want none", got)
	}
}

// GET /health must fail, not leave out held removals that it cannot read. Only
// that query is refused, although the area query reads the same rows.
func TestHealthFailsWhenHeldRetirementsCannotBeRead(t *testing.T) {
	f := newFanoutFixture(t)
	f.upload(f.fanoutStream("sub-a"), http.StatusCreated)
	f.upload(f.fanoutStream(), http.StatusCreated)
	conn := testConnection(t)
	ctx := context.Background()
	name := "refuse_held_" + strings.ReplaceAll(f.source, "-", "_")
	if _, err := conn.Exec(ctx, `
		CREATE FUNCTION `+name+`() RETURNS boolean LANGUAGE plpgsql AS $$
		BEGIN
			IF current_query() LIKE '%name: HeldRetirements %' THEN
				RAISE EXCEPTION 'reading refused by the test';
			END IF;
			RETURN true;
		END $$;
		CREATE POLICY `+name+` ON unit_status AS RESTRICTIVE FOR SELECT
		USING (NOT (source_id = '`+f.source+`' AND held_run IS NOT NULL) OR `+name+`());`,
	); err != nil {
		t.Fatalf("refuse reading the held retirements: %v", err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx,
			`DROP POLICY `+name+` ON unit_status; DROP FUNCTION `+name+`();`); err != nil {
			t.Errorf("lift the refusal: %v", err)
		}
	})
	f.expect(http.StatusInternalServerError, http.MethodGet, "/api/v1/health", aliceToken, nil)
}
