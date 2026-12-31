// Package ingest stores scan results. Every result that reaches the inventory
// goes through it and gets the same checks, whether it is uploaded or read by
// ilune-server import.
//
// The whole file is verified before any record is stored. The records are then
// stored in batches, with their change events. Finally the outcome is worked out,
// each complete unit is reconciled and the run is marked finished.
package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/experimental"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/internal/system"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// ErrRefused means an upload was rejected before anything was written.
var ErrRefused = errors.New("upload refused")

// ErrSourceDisabled refuses an upload to a disabled source, so that its inventory
// does not change.
var ErrSourceDisabled = errors.New("the source is disabled; enable it to upload to it")

// ErrScannerNotAllowed refuses or fails a scanner's upload, also one that is
// already running. It applies if:
//   - the token is revoked or expired
//   - the person who created the token no longer has its role
//   - the scanner is retired
//   - the source is no longer on the scanner's list
var ErrScannerNotAllowed = errors.New("the scanner may no longer upload to this source: " +
	"its token was revoked or expired, the scanner was retired, or the source was taken " +
	"off its list")

// Service ingests scan results.
type Service struct {
	Store *store.Store
	// Metadata returns the metadata of a compiled-in connector.
	Metadata func(connector string) (sdk.Metadata, bool)
	// Now returns the current time. The default is time.Now.
	Now func() time.Time
	// Logger receives problems that do not fail an upload. The default is
	// slog.Default().
	Logger *slog.Logger
	// uploadLimit is how many uploads can run at once. Zero means
	// defaultUploadLimit. Tests lower it.
	uploadLimit     int
	uploadSlotsOnce sync.Once
	uploadSlots     chan struct{}
	// headerPlaces limits how many uploads can read their header at once.
	headerPlacesOnce sync.Once
	headerPlaces     chan struct{}
	// callers counts the uploads in progress for each caller.
	callersMu sync.Mutex
	callers   map[string]int
	// Tests set these to shorten the timeouts.
	headerTimeout time.Duration
	idleTimeout   time.Duration
	// Tests set statistics to make it fail. If it is nil, Store is used.
	statistics inventoryStatistics
}

func (s *Service) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// Upload is one scan file to ingest.
type Upload struct {
	Workspace uuid.UUID
	// Source is the name of the source. Unless SourceID is set, a source that
	// does not exist is created from the file's header.
	Source string
	// SourceID, if set, is the source the caller may upload to. The upload is
	// refused if Source now means another source, because the source can be
	// deleted and its name used again after the caller was checked.
	SourceID uuid.UUID
	// Actor is who uploaded the file.
	Actor  string
	Stream io.Reader
	// ClientAddress and ClientAgent describe the sender as the control plane saw
	// it. A zero ClientAddress means unknown.
	ClientAddress netip.Addr
	ClientAgent   string
	// OverrideDeletionThreshold lets the run mark records absent even if the
	// deletion threshold would hold them.
	OverrideDeletionThreshold bool
	// OverrideRequest, if set, is the scan request that asked for the override.
	// The override then applies only if the request is still open and still asks
	// for it when the upload is about to reconcile.
	OverrideRequest uuid.UUID
	// ReadDeadline, if set, sets the deadline for the next read of Stream, as on
	// an HTTP connection. It is used to cut off an upload that stops sending.
	// Without it, only ctx limits the reads.
	ReadDeadline func(time.Time) error
	// ScannerToken is the token of the scanner that sent the upload, or uuid.Nil
	// for other callers. A scanner's upload opens its run, stores a batch or
	// reconciles a unit only while the token may still upload to the source.
	ScannerToken uuid.UUID
}

// What reconciliation did with a unit.
const (
	ReconciliationApplied            = "applied"
	ReconciliationHeldByThreshold    = "held_by_deletion_threshold"
	ReconciliationUnitIncomplete     = "unit_not_complete"
	ReconciliationRunNotReconcilable = "run_not_reconcilable"
)

// UnitResult is what happened to one coverage unit instance.
type UnitResult struct {
	Unit           record.Unit   `json:"unit"`
	Status         record.Status `json:"status"`
	Reason         string        `json:"reason,omitempty"`
	Cause          record.Cause  `json:"cause,omitempty"`
	Reconciliation string        `json:"reconciliation"`
	// Absent is the number of records marked absent. If the deletion threshold
	// held the unit, it is the number that would have been marked.
	Absent int `json:"absent"`
}

// Result describes a finished upload.
type Result struct {
	Run uuid.UUID
	// Overridden is true if the run could ignore the deletion threshold.
	Overridden bool
	Outcome    record.Outcome
	Records    int
	Events     map[string]int
	Coverage   []UnitResult
	// Problem says why the run failed. It is empty if the run did not fail.
	Problem string
	// Unseen lists the fan-out instances that an earlier run had and this run did
	// not list, such as a subscription's units. They were deleted, or Ilune lost
	// access. They are listed only if the discovery unit was complete. If the run
	// could be reconciled, they are retired and left out of area coverage, except
	// those in UnseenHeld. Their records are kept, except those in UnseenAbsent.
	Unseen []record.Unit
	// UnseenHeld lists the unseen instances that the deletion threshold did not
	// let the run retire. Their areas still count them.
	UnseenHeld []record.Unit
	// UnseenAbsent lists the retired instances whose records were also marked
	// absent. Their kind says that an instance that is not listed no longer
	// exists (sdk.UnitKind.AbsentWhenUnlisted).
	UnseenAbsent []record.Unit
	// Warnings holds the first 1,000 warning lines. Statistics counts all of
	// them.
	Statistics Statistics
	Warnings   []record.Warning
	// Reported is where the file's header says the scan ran. It can be nil.
	Reported *record.ScanOrigin
	// Runtime is the ilune version in the header. It is not verified.
	Runtime string
}

// Statistics counts what a run received and changed.
type Statistics struct {
	// Records counts the data records received, by type, even if the stream
	// failed verification and nothing was stored.
	Records    map[record.Type]int `json:"records"`
	Appeared   int                 `json:"appeared"`
	Changed    int                 `json:"changed"`
	Absent     int                 `json:"absent"`
	Reappeared int                 `json:"reappeared"`
	// Warnings is the sum of the counts on the warning lines.
	Warnings int `json:"warnings"`
	// OwnerStatesUnread is true if the stream had human owners and no account state of any.
	// Absent if it had none or the run failed.
	OwnerStatesUnread *bool `json:"owner_states_unread,omitempty"`
}

func statistics(got received, events map[string]int) Statistics {
	records := map[record.Type]int{}
	for _, recordType := range dataTypes {
		records[recordType] = got.counts[recordType]
	}
	return Statistics{
		Records: records, Appeared: events[EventAppeared], Changed: events[EventChanged],
		Absent: events[EventAbsent], Reappeared: events[EventReappeared], Warnings: got.warnings,
	}
}

// Upload ingests one scan file.
//   - If the file is rejected before the run exists, the error wraps ErrRefused.
//   - If no run can be created for another reason, such as ErrBusy, Upload
//     returns that error.
//   - Once the run exists, Upload returns its result. The run may have failed,
//     and an error may come with the result.
//
// A stream that fails verification stores no records. If storing fails, the
// batches already stored are kept.
//
// The header is read before the upload takes a place, so a caller that sends
// nothing does not block others. One caller can have only callerUploadLimit
// uploads in progress, including those still sending their header.
func (s *Service) Upload(ctx context.Context, upload Upload) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, UploadTimeout)
	defer cancel()
	leave, err := s.enterCaller(upload.Actor)
	if err != nil {
		return Result{}, err
	}
	defer leave()
	header, stream, free, err := s.admit(ctx, upload)
	if err != nil {
		return Result{}, err
	}
	defer free()
	meta, ok := s.Metadata(header.Connector.ID)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrRefused, cmp.Or(
			experimental.Missing(header.Connector.ID), fmt.Sprintf(
				"the file comes from connector %q, which this control plane does not have",
				header.Connector.ID)))
	}
	r, err := s.open(ctx, upload, header, meta)
	if err != nil {
		return Result{}, err
	}
	declared := newDeclaration(meta, header.Scope)
	received, ingestErr := s.ingest(ctx, r, stream, declared)
	result, err := s.finalise(ctx, r, finalisation{
		meta: meta, scope: declared.requested, received: received, problem: ingestErr,
		override: s.overrideStillAsked(ctx, upload),
	})
	result.Reported = header.Origin
	result.Runtime = header.Runtime
	return result, err
}

// overrideCheckTimeout limits the check of the scan request, which runs even if
// the caller has gone.
const overrideCheckTimeout = time.Minute

// overrideStillAsked reports whether the upload may still ignore the deletion
// threshold, after the stream has been read. An override from a scan request
// applies only while the request is open and asks for it. If that cannot be
// checked, the threshold applies.
func (s *Service) overrideStillAsked(ctx context.Context, upload Upload) bool {
	if !upload.OverrideDeletionThreshold || upload.OverrideRequest == uuid.Nil {
		return upload.OverrideDeletionThreshold
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), overrideCheckTimeout)
	defer cancel()
	var asks bool
	err := s.Store.InWorkspace(ctx, upload.Workspace,
		func(q *db.Queries) error {
			var err error
			asks, err = q.ScanRequestAsksOverride(ctx, upload.OverrideRequest)
			return err
		})
	if err != nil {
		s.logger().Warn("check the scan request that asked for the override; the deletion "+
			"threshold applies", "request", upload.OverrideRequest, "error", err)
		return false
	}
	return asks
}

// admit reads the header and then takes a place for the upload. The header stays
// in memory until then, so only headerReadLimit uploads can be at this stage.
func (s *Service) admit(
	ctx context.Context, upload Upload,
) (record.Header, *streamReader, func(), error) {
	leaveHeader, err := s.takeHeaderPlace(ctx, uploadQueueWait)
	if err != nil {
		return record.Header{}, nil, nil, err
	}
	defer leaveHeader()
	header, stream, err := s.readHeader(ctx, upload)
	if err != nil {
		return record.Header{}, nil, nil, err
	}
	free, err := s.takeUploadSlot(ctx, uploadQueueWait)
	if err != nil {
		return record.Header{}, nil, nil, err
	}
	return header, stream, free, nil
}

// readHeader reads the header line within the header timeout. After that, the
// stream is cut off if it sends nothing for the idle timeout.
func (s *Service) readHeader(
	ctx context.Context, upload Upload,
) (record.Header, *streamReader, error) {
	end, _ := ctx.Deadline()
	header, idle := s.timeouts()
	reader, deadlines := newDeadlineReader(upload, end)
	if deadlines != nil {
		if err := deadlines.start(header); err != nil {
			return record.Header{}, nil, fmt.Errorf("set the upload's read deadline: %w", err)
		}
	}
	stream := newStreamReader(reader)
	line, err := stream.header()
	if err != nil {
		return record.Header{}, nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if deadlines != nil {
		if err := deadlines.afterHeader(idle); err != nil {
			return record.Header{}, nil, err
		}
	}
	return line, stream, nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) open(
	ctx context.Context, upload Upload, header record.Header, meta sdk.Metadata,
) (*run, error) {
	r := &run{
		workspace: upload.Workspace, events: map[string]int{}, baseline: map[record.Unit]bool{},
		subjects: map[string]bool{}, scannerToken: upload.ScannerToken,
	}
	err := s.Store.InWorkspace(ctx, upload.Workspace, func(q *db.Queries) error {
		source, err := matchSource(ctx, q, upload, header, meta)
		if err != nil {
			return err
		}
		r.source = source
		if err := FailAbandonedRuns(ctx, q, source); err != nil {
			return err
		}
		if err := checkNotStale(ctx, q, source, header.StartedAt); err != nil {
			return err
		}
		return createRun(ctx, q, r, upload, header)
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// matchSource returns the named source, creating it from the header if needed. It
// refuses a source that is disabled, or that has a different integration or
// system from the file.
func matchSource(
	ctx context.Context, q *db.Queries, upload Upload, header record.Header, meta sdk.Metadata,
) (uuid.UUID, error) {
	existing, create, err := namedSource(ctx, q, upload)
	if err != nil {
		return uuid.Nil, err
	}
	if create {
		return createSource(ctx, q, upload, header, meta)
	}
	if !existing.Enabled {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrRefused, ErrSourceDisabled)
	}
	if existing.Integration != header.Connector.ID {
		return uuid.Nil, fmt.Errorf("%w: source %q uses integration %q, but the file comes "+
			"from %q", ErrRefused, upload.Source, existing.Integration, header.Connector.ID)
	}
	var config map[string]string
	if err := unmarshal(existing.Config, &config); err != nil {
		return uuid.Nil, err
	}
	if name, detail, same := system.Same(meta, config, header.Source); !same {
		return uuid.Nil, fmt.Errorf("%w: source %q has %s %q, but the file was scanned "+
			"from %q%s", ErrRefused, upload.Source, name, config[name], header.Source[name],
			detail)
	}
	return existing.ID, nil
}

// namedSource finds the source by name. It reports true if the source must be
// created. If SourceID is set, the source must exist and have that ID.
func namedSource(
	ctx context.Context, q *db.Queries, upload Upload,
) (db.GetSourceByNameRow, bool, error) {
	existing, err := q.GetSourceByName(ctx, upload.Source)
	switch {
	case errors.Is(err, pgx.ErrNoRows) && upload.SourceID == uuid.Nil:
		return existing, true, nil
	case errors.Is(err, pgx.ErrNoRows):
		return existing, false, fmt.Errorf("%w: source %q was deleted", ErrRefused, upload.Source)
	case err != nil:
		return existing, false, fmt.Errorf("find source %q: %w", upload.Source, err)
	case upload.SourceID != uuid.Nil && existing.ID != upload.SourceID:
		return existing, false, fmt.Errorf("%w: source %q was deleted and its name reused",
			ErrRefused, upload.Source)
	}
	return existing, false, nil
}

// createSource creates a source from the header. It refuses if another source
// already covers the same system.
func createSource(
	ctx context.Context, q *db.Queries, upload Upload, header record.Header, meta sdk.Metadata,
) (uuid.UUID, error) {
	settings := header.Source
	if settings == nil {
		// The column takes only an object, and a nil map is written as null.
		settings = map[string]string{}
	}
	config, err := marshal(settings)
	if err != nil {
		return uuid.Nil, err
	}
	other, err := SourceForSystem(ctx, q, meta, header.Source)
	if err != nil {
		return uuid.Nil, err
	}
	if other != "" {
		return uuid.Nil, fmt.Errorf("%w: source %q already covers this system; import into it",
			ErrRefused, other)
	}
	return q.CreateSource(ctx, db.CreateSourceParams{
		WorkspaceID: upload.Workspace, Name: upload.Source,
		Integration: header.Connector.ID, Config: config,
		CreatedBy: pgtype.Text{String: upload.Actor, Valid: upload.Actor != ""},
	})
}

// checkNotStale refuses a scan that started before the latest finished run of the
// source, so that an old file cannot replace newer results. This prevents
// mistakes, not attacks: the caller is allowed to write this inventory anyway.
func checkNotStale(
	ctx context.Context, q *db.Queries, source uuid.UUID, started time.Time,
) error {
	finished, err := q.LatestFinishedRun(ctx, source)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !finished.Valid) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find the latest run: %w", err)
	}
	if started.Before(finished.Time) {
		return fmt.Errorf("%w: the file's scan started at %s, before the source's latest "+
			"run finished at %s", ErrRefused, started.UTC().Format(time.RFC3339),
			finished.Time.UTC().Format(time.RFC3339))
	}
	return nil
}

// FailAbandonedRuns marks runs as failed if their upload stopped, so that they do
// not block the source. An upload calls it before checkNotStale. A failed run
// keeps its scan's start as its finish time, so files older than that scan are
// still refused. Scan requests and source deletion also call it.
func FailAbandonedRuns(ctx context.Context, q *db.Queries, source uuid.UUID) error {
	runs, err := q.FailAbandonedRuns(ctx, db.FailAbandonedRunsParams{
		SourceID: source, IdleSeconds: abandonedAfter.Seconds(),
	})
	if err != nil {
		return fmt.Errorf("fail abandoned runs of source %s: %w", source, err)
	}
	if len(runs) == 0 {
		return nil
	}
	err = q.FailAbandonedAttempts(ctx, db.FailAbandonedAttemptsParams{
		RunIds: runs,
		Error: pgtype.Text{
			String: fmt.Sprintf("abandoned: nothing was stored for %s", abandonedAfter), Valid: true,
		},
	})
	if err != nil {
		return fmt.Errorf("fail the attempts of abandoned runs %v: %w", runs, err)
	}
	return nil
}

// nextSequence locks the source and returns the number of its next run. It
// refuses if the source is disabled or the scanner may no longer upload to it.
func nextSequence(ctx context.Context, q *db.Queries, r *run) (int64, error) {
	sequence, err := q.NextRunSequence(ctx, r.source)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("%w: %w", ErrRefused, ErrSourceDisabled)
	}
	if err != nil {
		return 0, fmt.Errorf("assign a run sequence: %w", err)
	}
	err = checkScanner(ctx, q, r)
	if errors.Is(err, ErrScannerNotAllowed) {
		return 0, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return sequence, err
}

// checkScanner returns ErrScannerNotAllowed if the scanner may no longer upload
// to the source. Every transaction that writes records or reconciles calls it
// first, so a revoked token stops an upload at its next write.
func checkScanner(ctx context.Context, q *db.Queries, r *run) error {
	if r.scannerToken == uuid.Nil {
		return nil
	}
	allowed, err := q.ScannerTokenMayUpload(ctx, db.ScannerTokenMayUploadParams{
		TokenID: r.scannerToken, SourceID: r.source,
	})
	if err != nil {
		return fmt.Errorf("check that the scanner may still upload: %w", err)
	}
	if !allowed {
		return ErrScannerNotAllowed
	}
	return nil
}

func createRun(
	ctx context.Context, q *db.Queries, r *run, upload Upload, header record.Header,
) error {
	sequence, err := nextSequence(ctx, q, r)
	if err != nil {
		return err
	}
	scope := make([]string, len(header.Scope))
	for i, unit := range header.Scope {
		scope[i] = string(unit)
	}
	params := db.CreateRunParams{
		WorkspaceID: r.workspace, SourceID: r.source, Sequence: sequence,
		Trigger: "upload", Actor: upload.Actor, RequestedScope: scope,
		StartedAt:   pgtype.Timestamptz{Time: header.StartedAt, Valid: true},
		ClientAgent: optionalText(upload.ClientAgent),
	}
	if upload.ClientAddress.IsValid() {
		params.ClientAddress = &upload.ClientAddress
	}
	if header.Origin != nil {
		params.ReportedHost = optionalText(header.Origin.Hostname)
		params.ReportedCiJobUrl = optionalText(header.Origin.CIJobURL)
	}
	id, err := q.CreateRun(ctx, params)
	if store.ViolatesUnique(err, "scan_runs_one_active") {
		return fmt.Errorf("%w: the source already has a run in progress", ErrRefused)
	}
	if err != nil {
		return fmt.Errorf("create the run: %w", err)
	}
	attempt, err := q.CreateAttempt(ctx, db.CreateAttemptParams{
		WorkspaceID: r.workspace, RunID: id, Number: 1,
	})
	if err != nil {
		return fmt.Errorf("create the attempt: %w", err)
	}
	r.id, r.attempt, r.sequence, r.started = id, attempt, sequence, header.StartedAt
	return nil
}

func optionalText(text string) pgtype.Text {
	return pgtype.Text{String: text, Valid: text != ""}
}

// SourceForSystem returns the name of the source of this integration that reads
// the same system as file (see system.Same). It returns "" if there is none. It
// locks the sources of the integration until the transaction ends, so that two
// callers cannot both create a source for one system. Uploads and the API call it
// before they create a source.
func SourceForSystem(
	ctx context.Context, q *db.Queries, meta sdk.Metadata, file map[string]string,
) (string, error) {
	if err := q.LockSourceSystems(ctx, meta.ID); err != nil {
		return "", fmt.Errorf("lock the %s sources' systems: %w", meta.ID, err)
	}
	sources, err := q.ListSourceSystems(ctx, meta.ID)
	if err != nil {
		return "", fmt.Errorf("find a source for the system: %w", err)
	}
	for _, source := range sources {
		var config map[string]string
		if err := unmarshal(source.Config, &config); err != nil {
			return "", fmt.Errorf("read the settings of source %q: %w", source.Name, err)
		}
		if _, _, same := system.Same(meta, config, file); same {
			return source.Name, nil
		}
	}
	return "", nil
}
