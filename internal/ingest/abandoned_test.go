package ingest_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// stuckRun leaves a run unfinished, as if the upload process had died. The run
// was created idle ago, and its scan started at started. If lastBatch is not
// zero, a batch was stored that long ago.
func (h *harness) stuckRun(started time.Time, idle, lastBatch time.Duration) uuid.UUID {
	h.t.Helper()
	var run uuid.UUID
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		// The sequence comes from the source's counter, as for a real run.
		err := tx.QueryRow(ctx, `
			WITH c AS (
				UPDATE sources SET last_run_sequence = last_run_sequence + 1
				WHERE name = $1 RETURNING workspace_id, id, last_run_sequence)
			INSERT INTO scan_runs (workspace_id, source_id, sequence, trigger, actor, state,
			                       started_at, created_at)
			SELECT workspace_id, id, last_run_sequence, 'upload', 'test', 'running', $2,
			       now() - make_interval(secs => $3)
			FROM c
			RETURNING id`, h.source, started, idle.Seconds()).Scan(&run)
		if err != nil {
			return err
		}
		var attempt uuid.UUID
		err = tx.QueryRow(ctx, `
			INSERT INTO job_attempts (workspace_id, run_id, number, state)
			SELECT workspace_id, id, 1, 'running' FROM scan_runs WHERE id = $1
			RETURNING id`, run).Scan(&attempt)
		if err != nil || lastBatch == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO ingestion_batches (workspace_id, attempt_id, sequence, record_count, accepted_at)
			SELECT workspace_id, id, 0, 1, now() - make_interval(secs => $2)
			FROM job_attempts WHERE id = $1`, attempt, lastBatch.Seconds())
		return err
	})
	return run
}

func (h *harness) attemptState(run uuid.UUID) string {
	h.t.Helper()
	var state string
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT state FROM job_attempts WHERE run_id = $1 AND number = 1`, run).Scan(&state)
	})
	return state
}

func (h *harness) exec(fn func(context.Context, pgx.Tx) error) {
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
	tx, err := conn.Begin(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // A no-op after Commit.
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, h.workspace.String())
	if err == nil {
		err = fn(ctx, tx)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		h.t.Fatalf("exec: %v", err)
	}
}

// A run whose upload died never finishes, so the next upload must fail it instead
// of being refused forever.
func TestAnAbandonedRunIsFailedByTheNextUpload(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(2), coverage: complete()})
	started := h.clock
	stuck := h.stuckRun(started, 2*time.Hour, 90*time.Minute)

	result := h.mustUpload(scan{records: apps(2), coverage: complete(), started: started})

	if state := h.runState(stuck); state != "failed" {
		t.Errorf("abandoned run state = %s, want failed", state)
	}
	if state := h.attemptState(stuck); state != "failed" {
		t.Errorf("abandoned attempt state = %s, want failed", state)
	}
	if result.Outcome != record.OutcomeComplete {
		t.Errorf("retried upload outcome = %s, want complete", result.Outcome)
	}
}

func TestALiveRunIsNotFailed(t *testing.T) {
	tests := []struct {
		name            string
		idle, lastBatch time.Duration
	}{
		{"just created", time.Minute, 0},
		{"old but still storing batches", 3 * time.Hour, 5 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(scan{records: apps(1), coverage: complete()})
			live := h.stuckRun(h.clock, tt.idle, tt.lastBatch)
			_, err := h.upload(scan{records: apps(1), coverage: complete()}, false)
			if !errors.Is(err, ingest.ErrRefused) {
				t.Fatalf("upload during a live run: err = %v, want ErrRefused", err)
			}
			if state := h.runState(live); state != "running" {
				t.Errorf("live run state = %s, want running", state)
			}
		})
	}
}

// An upload that broke off has already stored part of a scan. The same file must
// still be accepted when it is sent again.
func TestTheSameFileCanBeSentAgainAfterABrokenUpload(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(2), coverage: complete()})
	started := h.clock.Add(-10 * time.Minute)
	file := func(at time.Time, broken bool) scan {
		return scan{records: apps(2), coverage: complete(), started: at, noTrailer: broken}
	}
	if broken := h.mustUpload(file(started, true)); broken.Outcome != record.OutcomeFailed {
		t.Fatalf("broken upload outcome = %s, want failed", broken.Outcome)
	}
	if _, err := h.upload(file(started, false), false); err != nil {
		t.Fatalf("sending the same file again: %v", err)
	}
	_, err := h.upload(file(started.Add(-20*time.Minute), false), false)
	if !errors.Is(err, ingest.ErrRefused) {
		t.Errorf("a file older than the broken upload's scan: err = %v, want ErrRefused", err)
	}
}

// Only a clash on the one-active-run index means that a run is in progress. Other
// clashes must be reported as they are.
func TestAnotherUniqueClashIsNotReportedAsARunInProgress(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete()})
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO scan_runs (workspace_id, source_id, sequence, trigger, actor, state)
			SELECT workspace_id, id, last_run_sequence + 1, 'upload', 'test', 'complete'
			FROM sources WHERE name = $1`, h.source)
		return err
	})
	_, err := h.upload(scan{records: apps(1), coverage: complete()}, false)
	if err == nil || errors.Is(err, ingest.ErrRefused) {
		t.Fatalf("err = %v, want an error that is not a refusal", err)
	}
	if !strings.Contains(err.Error(), "scan_runs_workspace_id_source_id_sequence_key") {
		t.Errorf("err = %v, want it to name the constraint", err)
	}
}
