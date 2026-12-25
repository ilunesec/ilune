package ingest_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

type scannerFixture struct {
	scanner uuid.UUID
	token   uuid.UUID
	source  uuid.UUID
}

// addScanner adds a scanner and a token to the source, which must exist. The
// scanner also lists a second source, so its list is not empty when this source
// is removed.
func (h *harness) addScanner() scannerFixture {
	h.t.Helper()
	f := scannerFixture{source: h.sourceID(h.source)}
	name := h.source
	h.source = name + "-other"
	h.mustUpload(scan{records: apps(1), coverage: complete(), tenant: "tenant-other"})
	other := h.sourceID(h.source)
	h.source = name
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO scanners (workspace_id, name, environment, created_by)
			VALUES ($1, 'ci', 'production', 'test') RETURNING id`, h.workspace).Scan(&f.scanner)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scanner_sources (workspace_id, scanner_id, source_id)
			VALUES ($1, $2, $3), ($1, $2, $4)`, h.workspace, f.scanner, f.source, other); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users
				(workspace_id, issuer, subject, name, role, granted_by, granted_at)
			VALUES ($1, 'https://issuer.test', 'someone', 'Someone', 'operator', 'test', now())
			ON CONFLICT DO NOTHING`, h.workspace); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO api_tokens (workspace_id, name, token_hash, created_by,
				creator_issuer, creator_subject, role, scope, scanner_id, expires_at)
			VALUES ($1, 'ci', $2, 'test', 'https://issuer.test', 'someone', 'operator', 'scanner',
				$3, now() + interval '1 day') RETURNING id`,
			h.workspace, []byte(uuid.NewString()), f.scanner).Scan(&f.token)
	})
	return f
}

type scannerChange struct {
	name string
	sql  string
	args func(scannerFixture) []any
}

func scannerChanges() []scannerChange {
	token := func(f scannerFixture) []any { return []any{f.token} }
	return []scannerChange{
		{"token revoked", `UPDATE api_tokens SET revoked_at = now() WHERE id = $1`, token},
		{
			"token expired",
			`UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id = $1`, token,
		},
		{
			"creator demoted",
			`UPDATE users SET role = 'viewer' WHERE issuer = 'https://issuer.test'
				AND subject = 'someone'`,
			func(scannerFixture) []any { return nil },
		},
		{
			"scanner retired", `UPDATE scanners SET retired_at = now() WHERE id = $1`,
			func(f scannerFixture) []any { return []any{f.scanner} },
		},
		{
			"source taken off the list",
			`DELETE FROM scanner_sources WHERE scanner_id = $1 AND source_id = $2`,
			func(f scannerFixture) []any { return []any{f.scanner, f.source} },
		},
	}
}

func (h *harness) apply(change scannerChange, f scannerFixture) {
	h.t.Helper()
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, change.sql, change.args(f)...)
		return err
	})
}

func (h *harness) scannerUpload(f scannerFixture, stream io.Reader) (ingest.Result, error) {
	h.t.Helper()
	result, err := h.service.Upload(context.Background(), ingest.Upload{
		Workspace: h.workspace, Source: h.source, SourceID: f.source, Actor: "test",
		Stream: stream, ScannerToken: f.token,
	})
	h.clock = h.clock.Add(time.Hour)
	return result, err
}

// A scanner with a valid token uploads like any other caller.
func TestScannerWithAUsableTokenUploads(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})
	f := h.addScanner()
	result, err := h.scannerUpload(f, bytes.NewReader(h.file(withRecords(
		scan{coverage: complete()}, apps(1)...))))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if got := unitResult(result, unitApps); got.Reconciliation != ingest.ReconciliationApplied ||
		got.Absent != 2 {
		t.Errorf("apps unit = %+v, want reconciliation applied with 2 absent", got)
	}
}

// The token is checked again when the run is created, so a change after sign-in
// still refuses the upload.
func TestScannerChangeBeforeTheRunOpensRefusesTheUpload(t *testing.T) {
	for _, change := range scannerChanges() {
		t.Run(change.name, func(t *testing.T) {
			h := newHarness(t)
			first := h.mustUpload(scan{records: apps(3), coverage: complete()})
			f := h.addScanner()
			h.apply(change, f)
			result, err := h.scannerUpload(f, bytes.NewReader(h.file(withRecords(
				scan{coverage: complete()}, apps(1)...))))
			if !errors.Is(err, ingest.ErrScannerNotAllowed) || !errors.Is(err, ingest.ErrRefused) {
				t.Errorf("upload error = %v, want ErrRefused and ErrScannerNotAllowed", err)
			}
			if result.Run != uuid.Nil {
				t.Errorf("the refused upload opened run %s", result.Run)
			}
			if latest := h.latestRun(); latest != first.Run {
				t.Errorf("latest run = %s, want the first upload's %s", latest, first.Run)
			}
		})
	}
}

// changeAtEOF applies a change when the stream has been read, after the run was
// created.
type changeAtEOF struct {
	reader io.Reader
	change func()
	done   bool
}

func (c *changeAtEOF) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	if errors.Is(err, io.EOF) && !c.done {
		c.done = true
		c.change()
	}
	return n, err
}

// A change while the stream is read must stop the run before it marks any record
// absent.
func TestScannerChangeDuringTheUploadStopsTheReconcile(t *testing.T) {
	for _, change := range scannerChanges() {
		t.Run(change.name, func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(scan{records: apps(3), coverage: complete()})
			f := h.addScanner()
			stream := &changeAtEOF{
				reader: bytes.NewReader(h.file(withRecords(scan{coverage: complete()}, apps(1)...))),
				change: func() { h.apply(change, f) },
			}
			result, err := h.scannerUpload(f, stream)
			if !errors.Is(err, ingest.ErrScannerNotAllowed) || errors.Is(err, ingest.ErrRefused) {
				t.Errorf("upload error = %v, want ErrScannerNotAllowed for a run that opened", err)
			}
			if !stream.done {
				t.Fatal("the stream was never read to its end")
			}
			if result.Outcome != record.OutcomeFailed ||
				!strings.Contains(result.Problem, ingest.ErrScannerNotAllowed.Error()) {
				t.Errorf("outcome %q, problem %q; want failed, saying the scanner may no longer upload",
					result.Outcome, result.Problem)
			}
			if got := unitResult(result, unitApps); got.Reconciliation == ingest.ReconciliationApplied {
				t.Errorf("apps unit = %+v, want it not reconciled", got)
			}
			if presence, _ := h.stored(record.TypeIdentity, "fake:2"); presence != "present" {
				t.Errorf("fake:2 is %q, want it still present", presence)
			}
			if state := h.runState(result.Run); state == "running" {
				t.Errorf("the failed run is still running")
			}
			if last := h.unitLastRun(unitApps); last == result.Run {
				t.Errorf("the refused run is the apps unit's last run")
			}
		})
	}
}

func (h *harness) unitLastRun(unit record.Unit) uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	source := h.sourceID(h.source)
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT last_run FROM unit_status
			WHERE source_id = $1 AND unit = $2`, source, string(unit)).Scan(&id)
	})
	return id
}

func (h *harness) latestRun() uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	source := h.sourceID(h.source)
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM scan_runs WHERE source_id = $1
			ORDER BY sequence DESC LIMIT 1`, source).Scan(&id)
	})
	return id
}

// changeAfterHeader applies a change after the header line, when the run exists
// and no batch is stored.
type changeAfterHeader struct {
	data    []byte
	change  func()
	changed bool
	read    int
}

func (c *changeAfterHeader) Read(p []byte) (int, error) {
	if c.read == 0 {
		header := bytes.IndexByte(c.data, '\n') + 1
		c.read = copy(p, c.data[:header])
		return c.read, nil
	}
	if !c.changed {
		c.changed = true
		c.change()
	}
	if c.read == len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.read:])
	c.read += n
	return n, nil
}

// A change before the records are stored must stop all of them.
func TestScannerChangeBeforeTheRecordsStoresNone(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})
	f := h.addScanner()
	revoke := scannerChanges()[0]
	stream := &changeAfterHeader{
		data:   h.file(withRecords(scan{coverage: complete()}, apps(5)...)),
		change: func() { h.apply(revoke, f) },
	}
	result, err := h.scannerUpload(f, stream)
	if !errors.Is(err, ingest.ErrScannerNotAllowed) {
		t.Errorf("upload error = %v, want ErrScannerNotAllowed", err)
	}
	if !stream.changed || result.Run == uuid.Nil {
		t.Fatalf("the change came after the run opened = %v, run %s; want both", stream.changed,
			result.Run)
	}
	if result.Outcome != record.OutcomeFailed {
		t.Errorf("outcome = %q, want failed", result.Outcome)
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:4"); presence != "missing" {
		t.Errorf("fake:4 is %q, want it never stored", presence)
	}
}
