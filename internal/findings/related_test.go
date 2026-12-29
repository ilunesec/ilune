package findings_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// A directory often lists an identity and a cloud platform grants it access.
// Here "entra" lists identities and "azure" the grants.
const (
	identitySource = "entra"
	grantSource    = "azure"
)

func vendor() []record.Line {
	identity := app("fake:vendor", unitApps)
	identity.Origin = record.OriginThirdParty
	return owned(identity)
}

const vendorPrivileged = "external_privileged fake:vendor"

// The order in which the sources are imported must not matter.
func TestAGrantInAnotherSourceCounts(t *testing.T) {
	cases := []struct {
		name       string
		grantFirst bool
		// The unit is complete before the grant appears.
		addedLater bool
		privileged bool
		want       bool
	}{
		{name: "identity first", privileged: true, want: true},
		{name: "grant first", grantFirst: true, privileged: true, want: true},
		{name: "not privileged", privileged: false, want: false},
		{name: "grant added later", addedLater: true, privileged: true, want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			grants := one(grant("fake:vendor", c.privileged))
			if c.addedLater {
				h.scanAs(grantSource, one(grant("fake:other", true)), nil)
			}
			if c.grantFirst {
				h.scanAs(grantSource, grants, nil)
				h.scanAs(identitySource, vendor(), nil)
			} else {
				h.scanAs(identitySource, vendor(), nil)
				h.scanAs(grantSource, grants, nil)
			}
			if got := slices.Contains(h.open(), vendorPrivileged); got != c.want {
				t.Errorf("external_privileged open = %v, want %v; open: %v", got, c.want, h.open())
			}
		})
	}
}

// The grant counts once its unit is complete, even if the scan that completes
// it sends it unchanged.
func TestAGrantFromAPartialUnitCountsOnceTheUnitIsComplete(t *testing.T) {
	h := newHarness(t)
	h.scanAs(identitySource, vendor(), nil)
	grants := one(grant("fake:vendor", true))
	h.scanAs(grantSource, grants, map[record.Unit]record.Status{unitGrants: record.StatusPartial})
	if open := h.open(); slices.Contains(open, vendorPrivileged) {
		t.Fatalf("open findings = %v, want no external_privileged from a partial unit", open)
	}
	h.scanAs(grantSource, grants, nil)
	if open := h.open(); !slices.Contains(open, vendorPrivileged) {
		t.Errorf("open findings = %v, want external_privileged once the unit is complete", open)
	}
}

// A partial scan that leaves out the grant must not resolve the finding.
func TestAFindingFromAnotherSourceStaysOpenWhileItsUnitIsPartial(t *testing.T) {
	h := newHarness(t)
	h.scanAs(identitySource, vendor(), nil)
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	h.scanAs(grantSource, nil, map[record.Unit]record.Status{unitGrants: record.StatusPartial})
	if open := h.open(); !slices.Contains(open, vendorPrivileged) {
		t.Fatalf("after a partial run of the grant's unit: %v, want the finding open", open)
	}
	h.scanAs(identitySource, vendor(), nil)
	if open := h.open(); !slices.Contains(open, vendorPrivileged) {
		t.Fatalf("after the identity's source again: %v, want the finding open", open)
	}
	h.scanAs(grantSource, nil, nil)
	if open := h.open(); slices.Contains(open, vendorPrivileged) {
		t.Fatalf("after a complete run without the grant: %v, want the finding resolved", open)
	}
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	if open := h.open(); !slices.Contains(open, vendorPrivileged) {
		t.Errorf("after the grant came back: %v, want the finding open again", open)
	}
}

// The identity's unit is still complete, even if the last scan read other
// units.
func TestAGrantRemovedAfterAScanOfOtherUnitsResolves(t *testing.T) {
	h := newHarness(t)
	h.scanAs(identitySource, vendor(), nil)
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	h.units = []record.Unit{unitRoles}
	h.scanAs(identitySource, nil, nil)
	h.units = nil
	h.scanAs(grantSource, nil, nil)
	if open := h.open(); slices.Contains(open, vendorPrivileged) {
		t.Errorf("open findings = %v, want external_privileged resolved", open)
	}
}

func TestAGrantThatBecomesPrivilegedCounts(t *testing.T) {
	h := newHarness(t)
	h.scanAs(identitySource, vendor(), nil)
	h.scanAs(grantSource, one(grant("fake:vendor", false)), nil)
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	if open := h.open(); !slices.Contains(open, vendorPrivileged) {
		t.Errorf("open findings = %v, want external_privileged", open)
	}
}

// A change to the usage also triggers a new evaluation.
func TestUsageInAnotherSourceCounts(t *testing.T) {
	h := newHarness(t)
	h.scanAs(grantSource, lines(owned(app("fake:idle", unitApps)),
		one(grant("fake:idle", true))), nil)
	h.scanAs(identitySource, one(usage("fake:idle", at("2026-05-01T00:00:00Z"), "unspecified")),
		nil)
	want := []string{"privileged_stale fake:idle", "stale fake:idle"}
	if got := h.open(); !slices.Equal(got, want) {
		t.Fatalf("open findings = %v, want %v", got, want)
	}
	h.scanAs(identitySource, one(usage("fake:idle", &h.clock, "unspecified")), nil)
	if got := h.open(); len(got) != 0 {
		t.Errorf("after recent use: %v, want nothing open", got)
	}
}

func TestAStaleFindingShowsTheLatestRecordedUse(t *testing.T) {
	const newer, older = "2026-05-01T00:00:00Z", "2026-04-01T00:00:00Z"
	dated := func(when string) record.Usage { return usage("fake:idle", at(when), "unspecified") }
	undated := usage("fake:idle", nil, "token_lifetime")
	cases := []struct {
		name       string
		own, other record.Usage
		want       string
	}{
		{name: "newer in its own source", own: dated(newer), other: dated(older), want: newer},
		{name: "newer in the other source", own: dated(older), other: dated(newer), want: newer},
		{name: "undated in its own source", own: undated, other: dated(older), want: older},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			idle := app("fake:idle", unitApps)
			idle.CreatedAt = at("2026-01-01T00:00:00Z")
			h := newHarness(t)
			h.scanAs(identitySource, lines(owned(idle), one(c.own)), nil)
			h.scanAs(grantSource, one(c.other), nil)
			if got := h.staleLastUse(); got != c.want {
				t.Errorf("stale shows last use %q, want %q", got, c.want)
			}
		})
	}
}

func (h *harness) staleLastUse() string {
	h.t.Helper()
	for _, row := range h.findings(pgtype.Bool{Bool: true, Valid: true}) {
		if row.CheckID != "stale" {
			continue
		}
		var detail struct {
			LastUsedAt string `json:"last_used_at"`
		}
		if err := json.Unmarshal(row.Detail, &detail); err != nil {
			h.t.Fatal(err)
		}
		return detail.LastUsedAt
	}
	h.t.Fatalf("open findings = %v, want stale", h.open())
	return ""
}

func TestUseInAnySourceKeepsAnIdentityFromBeingStale(t *testing.T) {
	h := newHarness(t)
	h.scanAs(identitySource, lines(owned(app("fake:busy", unitApps)),
		one(usage("fake:busy", at("2026-05-01T00:00:00Z"), "unspecified"))), nil)
	h.scanAs(grantSource, one(usage("fake:busy", &h.clock, "unspecified")), nil)
	if got := h.open(); len(got) != 0 {
		t.Errorf("open findings = %v, want none", got)
	}
}

func TestTheIdentityListReadsGrantsFromEverySource(t *testing.T) {
	h := newHarness(t)
	h.scanAs(identitySource, vendor(), nil)
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	// Two Azure sources can both record a grant on a management group above
	// their subscriptions.
	h.scanAs("azure-2", one(grant("fake:vendor", true)), nil)
	entra := h.sourceID(identitySource)
	h.inWorkspace(func(ctx context.Context, q *db.Queries) error {
		summaries, err := q.IdentitySummaries(ctx, "fake:vendor")
		if err != nil {
			return err
		}
		if len(summaries) != 1 || summaries[0].GrantCount != 1 ||
			summaries[0].PrivilegedCount != 1 {
			t.Errorf("summaries = %+v, want one with 1 grant, privileged", summaries)
		}
		for name, params := range map[string]db.CountIdentitiesParams{
			"privileged":          {Privileged: true},
			"external_privileged": {Checks: []string{"external_privileged"}},
		} {
			params.Presences, params.RecordTypes = []string{"present"}, []string{"identity"}
			params.SourceIds = []uuid.UUID{entra}
			count, err := q.CountIdentities(ctx, params)
			if err != nil {
				return err
			}
			if count != 1 {
				t.Errorf("identities filtered by %s = %d, want 1", name, count)
			}
		}
		people, err := q.PeopleCounts(ctx, []string{"fake:alice"})
		if err != nil {
			return err
		}
		if len(people) != 1 || people[0].Privileged != 1 {
			t.Errorf("people counts = %+v, want fake:alice owning 1 privileged identity", people)
		}
		return nil
	})
}

// Importing one source must not evaluate all of the others.
func TestOnlyIdentitiesWhoseGrantsChangedAreEvaluatedAgain(t *testing.T) {
	h := newHarness(t)
	identities := vendor()
	for i := range 300 {
		identities = append(identities, app(fmt.Sprintf("fake:orphan-%03d", i), unitApps))
	}
	h.scanAs(identitySource, identities, nil)
	before := time.Now()
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	got := h.evaluatedSince(identitySource, before)
	if !slices.Equal(got, []string{vendorPrivileged}) {
		t.Errorf("evaluated again in %s: %v, want only %s", identitySource, got, vendorPrivileged)
	}
	before = time.Now()
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	if got = h.evaluatedSince(identitySource, before); len(got) != 0 {
		t.Errorf("after an import that changed nothing: %v evaluated again, want none", got)
	}
	orphans := 0
	for _, finding := range h.open() {
		if strings.HasPrefix(finding, "no_owner fake:orphan-") {
			orphans++
		}
	}
	if orphans != 300 {
		t.Errorf("open no_owner findings = %d, want the 300 the source reported", orphans)
	}
}

func TestOneDependentSourceFailingLeavesTheOthersEvaluated(t *testing.T) {
	h := newHarness(t)
	log := h.logs()
	h.scanAs("entra-good", vendor(), nil)
	h.connectors["gone"] = true
	h.connector = "gone"
	h.scanAs("entra-gone", vendor(), nil)
	h.connector = "fake"
	h.scanAs("entra-failing", vendor(), nil)
	delete(h.connectors, "gone")
	h.refuseEvidence("entra-failing")
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	if got := h.reporting(vendorPrivileged); !slices.Equal(got, []string{"entra-good"}) {
		t.Errorf("sources reporting %s = %v, want entra-good alone; log:\n%s", vendorPrivileged, got, log)
	}
	for _, want := range []string{`integration \"gone\"`, "evidence refused by the test"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log does not name the failure %q:\n%s", want, log)
		}
	}
}

func TestFindingDependentSourcesFailingIsLogged(t *testing.T) {
	h := newHarness(t)
	log := h.logs()
	h.scanAs(identitySource, vendor(), nil)
	h.refuseReading("scan_runs", identitySource, "DependentIdentities")
	h.scanAs(grantSource, lines(one(grant("fake:vendor", true)),
		one(app("fake:orphan", unitApps))), nil)
	if got := h.reporting(vendorPrivileged); len(got) != 0 {
		t.Errorf("sources reporting %s = %v, want none", vendorPrivileged, got)
	}
	if got := h.reporting("no_owner fake:orphan"); !slices.Equal(got, []string{grantSource}) {
		t.Errorf("sources reporting the importing source's own finding = %v, want %s",
			got, grantSource)
	}
	if !strings.Contains(log.String(), "find the identities of other sources") {
		t.Errorf("log does not name the failure:\n%s", log)
	}
}

func (h *harness) logs() *bytes.Buffer {
	var out bytes.Buffer
	h.service.Logger = slog.New(slog.NewJSONHandler(&out, nil))
	return &out
}

func (h *harness) inWorkspace(fn func(context.Context, *db.Queries) error) {
	h.t.Helper()
	ctx := context.Background()
	err := h.store.InWorkspace(ctx, h.workspace, func(q *db.Queries) error { return fn(ctx, q) })
	if err != nil {
		h.t.Fatal(err)
	}
}

// sql runs fn on its own connection, for things that the queries cannot do.
func (h *harness) sql(fn func(context.Context, pgx.Tx) error) {
	h.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(ctx); err != nil {
			h.t.Errorf("close the test connection: %v", err)
		}
	}()
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`,
			h.workspace.String())
		if err != nil {
			return err
		}
		return fn(ctx, tx)
	})
	if err != nil {
		h.t.Fatalf("sql: %v", err)
	}
}

func (h *harness) sourceID(name string) uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM sources WHERE name = $1`, name).Scan(&id)
	})
	return id
}

func (h *harness) evaluatedSince(source string, since time.Time) []string {
	h.t.Helper()
	var found []string
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT f.check_id || ' ' || o.key FROM finding_sources s
			JOIN findings f ON f.workspace_id = s.workspace_id AND f.id = s.finding_id
			JOIN objects o ON o.workspace_id = f.workspace_id AND o.id = f.object_id
			JOIN sources src ON src.id = s.source_id
			WHERE src.name = $1 AND s.last_seen > $2
			ORDER BY 1`, source, since)
		if err != nil {
			return err
		}
		found, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return found
}

// reporting lists the sources whose evidence keeps the finding open.
func (h *harness) reporting(finding string) []string {
	h.t.Helper()
	var names []string
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT src.name FROM finding_sources s
			JOIN findings f ON f.workspace_id = s.workspace_id AND f.id = s.finding_id
			JOIN objects o ON o.workspace_id = f.workspace_id AND o.id = f.object_id
			JOIN sources src ON src.id = s.source_id
			WHERE f.check_id || ' ' || o.key = $1 AND f.resolved_at IS NULL
			ORDER BY 1`, finding)
		if err != nil {
			return err
		}
		names, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return names
}

func (h *harness) refuseEvidence(source string) {
	h.t.Helper()
	id := h.sourceID(source)
	name := "refuse_evidence_" + strings.ReplaceAll(id.String(), "-", "_")
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'evidence refused by the test'; END $$;
			CREATE TRIGGER `+name+` BEFORE INSERT OR UPDATE ON finding_sources
			FOR EACH ROW WHEN (NEW.source_id = '`+id.String()+`')
			EXECUTE FUNCTION `+name+`();`)
		return err
	})
	h.t.Cleanup(func() {
		h.sql(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DROP TRIGGER `+name+` ON finding_sources; `+
				`DROP FUNCTION `+name+`();`)
			return err
		})
	})
}

func (h *harness) refuseReading(table, source, query string) {
	h.t.Helper()
	id := h.sourceID(source)
	name := "refuse_" + table + "_" + strings.ReplaceAll(id.String(), "-", "_")
	// sqlc starts each statement with a comment that has the query's name.
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION `+name+`() RETURNS boolean LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'reading refused by the test'; END $$;
			CREATE POLICY `+name+` ON `+table+` AS RESTRICTIVE FOR SELECT
			USING (source_id <> '`+id.String()+`'
			       OR position('-- name: `+query+` ' IN current_query()) = 0 OR `+name+`());`)
		return err
	})
	h.t.Cleanup(func() {
		h.sql(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DROP POLICY `+name+` ON `+table+`; DROP FUNCTION `+name+`();`)
			return err
		})
	})
}

// Moving findings can take seconds, so it runs only if a source stopped
// reporting a finding and did not resolve it.
func TestFindingsAreMovedOnlyIfOneMayNeedIt(t *testing.T) {
	h := newHarness(t)
	h.refuseMoving()
	// An evaluation that tries to move findings fails and stores nothing.
	h.scanAs(identitySource, vendor(), nil)
	h.scanAs(grantSource, one(grant("fake:vendor", true)), nil)
	if open := h.open(); !slices.Contains(open, vendorPrivileged) {
		t.Fatalf("after first scans: %v, want the finding open", open)
	}
	h.scanAs(grantSource, nil, nil)
	if open := h.open(); slices.Contains(open, vendorPrivileged) {
		t.Errorf("after the only source that reported it stopped: %v, want it resolved", open)
	}
}

// refuseMoving makes RepointFindings fail in this workspace.
func (h *harness) refuseMoving() {
	h.t.Helper()
	name := "refuse_moving_" + strings.ReplaceAll(h.workspace.String(), "-", "_")
	// sqlc starts each statement with a comment that has the query's name.
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'moving findings refused by the test'; END $$;
			CREATE TRIGGER `+name+` BEFORE UPDATE ON findings FOR EACH STATEMENT
			WHEN (current_setting('ilune.workspace_id', true) = '`+h.workspace.String()+`'
			      AND position('-- name: RepointFindings ' IN current_query()) > 0)
			EXECUTE FUNCTION `+name+`();`)
		return err
	})
	h.t.Cleanup(func() {
		h.sql(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DROP TRIGGER `+name+` ON findings; DROP FUNCTION `+name+`();`)
			return err
		})
	})
}
