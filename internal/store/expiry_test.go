package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

// An expiry is a date, "none" or "unknown", so a query must not read the two
// words as dates.
func TestQueriesReadOnlyDatesAsExpiry(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	seedExpiries(t, s, workspace)

	cutoff := pgtype.Timestamptz{Time: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}
	var listed, reported []string
	var counted int64
	err := s.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		records, err := q.ListRecords(ctx, db.ListRecordsParams{
			ExpiringBefore: cutoff, PageSize: 10,
		})
		if err != nil {
			return err
		}
		for _, row := range records {
			listed = append(listed, row.Key)
		}
		if counted, err = q.CountRecords(ctx, db.CountRecordsParams{
			ExpiringBefore: cutoff,
		}); err != nil {
			return err
		}
		rows, err := q.ReportCredentialExpiry(ctx, db.ReportCredentialExpiryParams{
			WindowEnd: cutoff.Time, RotationCutoff: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		})
		for _, row := range rows {
			reported = append(reported, row.Key)
		}
		return err
	})
	if err != nil {
		t.Fatalf("read the expiries: %v", err)
	}

	if want := []string{"past"}; !slices.Equal(listed, want) || counted != 1 {
		t.Errorf("expiring records = %v, counted %d, want %v", listed, counted, want)
	}
	// The report also lists what never expires.
	if want := []string{"none", "past"}; !slices.Equal(reported, want) {
		t.Errorf("reported credentials = %v, want %v", reported, want)
	}
}

// seedExpiries stores one present credential for each form of expiry. The
// credential's key names the form.
func seedExpiries(t *testing.T, s *Store, workspace uuid.UUID) {
	t.Helper()
	source := idInWorkspace(t, s, workspace, `INSERT INTO sources
		(workspace_id, name, integration, config)
		VALUES ($1, 'tenant', 'entra', '{}') RETURNING id`, workspace)
	for key, expiry := range map[string]string{
		"none": "none", "unknown": "unknown",
		"past": "2025-01-01T00:00:00Z", "future": "2035-01-01T00:00:00Z",
	} {
		idInWorkspace(t, s, workspace, `WITH object AS (
				INSERT INTO objects (workspace_id, key) VALUES ($1, $3))
			INSERT INTO records (workspace_id, source_id, record_type, key, unit, kind,
				presence, content, content_hash, version, first_seen_run, last_seen_run,
				last_seen_sequence, last_seen_at)
			VALUES ($1, $2, 'credential', $3, 'applications', 'secret', 'present',
				jsonb_build_object('expiry', $4::text), '\x00', 1, gen_random_uuid(),
				gen_random_uuid(), 1, now())
			RETURNING source_id`, workspace, source, key, expiry)
	}
}
