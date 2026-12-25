package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/findings"
	"github.com/ilunesec/ilune/internal/scheduler"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

// A heartbeat older than this means the scheduler stopped.
const staleHeartbeat = time.Minute

// conflictError is for a request that does not fit the current state, such as a
// scan while another is running. Its message is safe to return.
type conflictError struct {
	message string
	run     uuid.UUID
}

func (e conflictError) Error() string { return e.message }

func (h *handlers) source(
	ctx context.Context, q *db.Queries, id uuid.UUID,
) (apiserver.Source, error) {
	row, err := q.GetSource(ctx, id)
	if err != nil {
		return apiserver.Source{}, err
	}
	plan, err := loadScheduling(ctx, q)
	if err != nil {
		return apiserver.Source{}, err
	}
	return toSource(row, plan)
}

// scheduling is what is needed to work out each source's next scan.
type scheduling struct {
	last    map[uuid.UUID]time.Time
	scanned map[uuid.UUID]bool
}

func loadScheduling(ctx context.Context, q *db.Queries) (scheduling, error) {
	rows, err := q.LastScheduledRequests(ctx)
	if err != nil {
		return scheduling{}, fmt.Errorf("read the latest scheduled requests: %w", err)
	}
	plan := scheduling{last: make(map[uuid.UUID]time.Time, len(rows)), scanned: map[uuid.UUID]bool{}}
	for _, row := range rows {
		plan.last[row.SourceID] = row.RequestedAt
	}
	scanned, err := q.ScannedSources(ctx)
	if err != nil {
		return scheduling{}, fmt.Errorf("read which sources a scanner may scan: %w", err)
	}
	for _, id := range scanned {
		plan.scanned[id] = true
	}
	return plan, nil
}

// A source is next due one interval after its last scheduled request, or at
// once if it never had one. It has no next scan if the schedule or the source
// is off, it is past its end date, or no scanner may scan it.
func scheduleOf(row db.Source, plan scheduling) apiserver.Schedule {
	schedule := apiserver.Schedule{
		Enabled: row.ScheduleEnabled, IntervalHours: int(row.ScheduleIntervalHours),
	}
	ended := row.EndsOn.Valid && row.EndsOn.Time.Before(today())
	if !row.ScheduleEnabled || !row.Enabled || ended || !plan.scanned[row.ID] {
		return schedule
	}
	next := row.CreatedAt
	if last, ok := plan.last[row.ID]; ok {
		next = last.Add(time.Duration(row.ScheduleIntervalHours) * time.Hour)
	}
	schedule.NextScanAt = &next
	return schedule
}

func setSourceLifecycle(params *db.CreateSourceParams, body *apiserver.NewSource) error {
	var err error
	params.Environment, params.EndsOn, err = lifecycleValues(body.Environment, body.EndsOn)
	return err
}

func lifecycleValues(
	environment *apiserver.Environment, endsOn *openapi_types.Date,
) (pgtype.Text, pgtype.Date, error) {
	var stored pgtype.Text
	if environment != nil {
		if !environment.Valid() {
			return stored, pgtype.Date{}, badRequestError{message: "environment must be " +
				"production, pre-production, staging, testing or development"}
		}
		stored = pgtype.Text{String: string(*environment), Valid: true}
	}
	if endsOn == nil {
		return stored, pgtype.Date{}, nil
	}
	return stored, pgtype.Date{Time: endsOn.Time, Valid: true}, nil
}

func environmentOf(stored pgtype.Text) *apiserver.Environment {
	if !stored.Valid {
		return nil
	}
	environment := apiserver.Environment(stored.String)
	return &environment
}

// End dates are UTC days.
func today() time.Time {
	return time.Now().UTC().Truncate(24 * time.Hour)
}

// RequestScan implements apiserver.StrictServerInterface. Ilune never scans
// itself. It asks every active scanner that may scan the source.
func (h *handlers) RequestScan(
	ctx context.Context, request apiserver.RequestScanRequestObject,
) (apiserver.RequestScanResponseObject, error) {
	p := principalFrom(ctx)
	override := request.Body != nil && isTrue(request.Body.OverrideDeletionThreshold)
	var opened []uuid.UUID
	var refused string
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		opened, refused, err = openSourceRequests(ctx, q, request.Id, p.Actor(), override)
		if err != nil || refused != "" {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "scan.requested", Target: request.Id.String(), Outcome: access.OutcomeSucceeded,
			Detail: map[string]any{"requests": opened, "override_deletion_threshold": override},
		})
	})
	if err != nil {
		return nil, err
	}
	if refused != "" {
		return nil, conflictError{message: refused}
	}
	states, err := h.scanRequests(ctx, opened)
	return apiserver.RequestScan202JSONResponse(states), err
}

// openSourceRequests requests a scan from each scanner that may scan the
// source. It returns a reason if it cannot:
//
//   - the source is disabled or past its end date
//   - it has an open request or an unfinished run
//   - no scanner may scan it
//
// The reason is not an error, so that the transaction still saves any abandoned
// run that Busy marked as failed.
func openSourceRequests(
	ctx context.Context, q *db.Queries, source uuid.UUID, actor string, override bool,
) ([]uuid.UUID, string, error) {
	busy, err := scheduler.Busy(ctx, q, source)
	switch {
	case errors.Is(err, scheduler.ErrNoSource):
		return nil, "", access.ErrNotFound
	case err != nil || busy != "":
		return nil, busy, err
	}
	rows, err := q.OpenSourceScanRequests(ctx, db.OpenSourceScanRequestsParams{
		RequestedBy: actor, Trigger: "on_demand", OverrideDeletionThreshold: override,
		SourceID: source,
	})
	if err != nil {
		return nil, "", fmt.Errorf("request a scan of %s: %w", source, err)
	}
	if len(rows) == 0 {
		return nil, "no scanner may scan this source; allow it on a scanner's page first", nil
	}
	ids := make([]uuid.UUID, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids, "", nil
}

// CancelScanRequest implements apiserver.StrictServerInterface.
func (h *handlers) CancelScanRequest(
	ctx context.Context, request apiserver.CancelScanRequestRequestObject,
) (apiserver.CancelScanRequestResponseObject, error) {
	p := principalFrom(ctx)
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		cancelled, err := q.CancelScanRequest(ctx, request.Id)
		if err != nil {
			return err
		}
		if len(cancelled) == 0 {
			return h.whyNotCancelled(ctx, q, request.Id)
		}
		ids := make([]uuid.UUID, len(cancelled))
		for i, row := range cancelled {
			ids[i] = row.ID
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "scan.request_cancelled", Target: request.Id.String(),
			Outcome: access.OutcomeSucceeded,
			Detail:  map[string]any{"source": cancelled[0].SourceID, "requests": ids},
		})
	})
	if err != nil {
		return nil, err
	}
	states, err := h.scanRequests(ctx, []uuid.UUID{request.Id})
	if err != nil {
		return nil, err
	}
	if len(states) == 0 {
		return nil, access.ErrNotFound
	}
	return apiserver.CancelScanRequest200JSONResponse(states[0]), nil
}

// whyNotCancelled returns the error for a request that could not be cancelled,
// because it does not exist or is closed.
func (h *handlers) whyNotCancelled(ctx context.Context, q *db.Queries, id uuid.UUID) error {
	rows, err := q.GetScanRequests(ctx, []uuid.UUID{id})
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return access.ErrNotFound
	}
	return conflictError{message: fmt.Sprintf("the scan request has already ended %s",
		rows[0].Outcome.String)}
}

func (h *handlers) scanRequests(
	ctx context.Context, ids []uuid.UUID,
) ([]apiserver.ScannerScanRequestState, error) {
	states := []apiserver.ScannerScanRequestState{}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.GetScanRequests(ctx, ids)
		for _, row := range rows {
			states = append(states, scanRequestState(db.ListScanRequestsRow(row)))
		}
		return err
	})
	return states, err
}

// SetSchedule implements apiserver.StrictServerInterface.
func (h *handlers) SetSchedule(
	ctx context.Context, request apiserver.SetScheduleRequestObject,
) (apiserver.SetScheduleResponseObject, error) {
	body := request.Body
	if body == nil || body.IntervalHours < 1 || body.IntervalHours > 8760 {
		return nil, badRequestError{message: "interval_hours must be between 1 and 8760"}
	}
	p := principalFrom(ctx)
	var source apiserver.Source
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		_, err := q.SetSchedule(ctx, db.SetScheduleParams{
			ID: request.Id, Enabled: body.Enabled,
			IntervalHours: int32(body.IntervalHours), //nolint:gosec // G115: at most 8760.
		})
		if err != nil {
			return err
		}
		if source, err = h.source(ctx, q, request.Id); err != nil {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "source.schedule_set", Target: request.Id.String(),
			Outcome: access.OutcomeSucceeded,
			Detail:  map[string]any{"enabled": body.Enabled, "interval_hours": body.IntervalHours},
		})
	})
	return apiserver.SetSchedule200JSONResponse(source), err
}

// GetHealth implements apiserver.StrictServerInterface.
func (h *handlers) GetHealth(
	ctx context.Context, _ apiserver.GetHealthRequestObject,
) (apiserver.GetHealthResponseObject, error) {
	database, err := h.databaseHealth(ctx)
	if err != nil {
		return nil, err
	}
	health := apiserver.Health{
		Database: database, Sources: []apiserver.SourceHealth{}, Build: h.build,
	}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		sources, err := q.ListSources(ctx)
		if err != nil {
			return fmt.Errorf("read the sources: %w", err)
		}
		if health.Scheduler, err = schedulerHealth(ctx, q, sources); err != nil {
			return err
		}
		if health.Sources, err = sourceHealth(ctx, q, sources); err != nil {
			return err
		}
		tokens, err := h.access.APITokenHealth(ctx, q, time.Now(), findings.ExpiringWindow)
		health.ApiTokens = apiserver.APITokenHealth{
			Expiring: tokens.Expiring, ExpiredInUse: tokens.ExpiredInUse,
		}
		return err
	})
	return apiserver.GetHealth200JSONResponse(health), err
}

// A full connection pool does not mean that the database is unreachable, so the
// request is answered as busy.
func (h *handlers) databaseHealth(ctx context.Context) (apiserver.DatabaseHealth, error) {
	database, err := h.database.Health(ctx)
	if errors.Is(err, store.ErrNoConnection) {
		return apiserver.DatabaseHealth{}, err
	}
	if err != nil {
		h.logger.Warn("read database health", "error", err)
		return apiserver.DatabaseHealth{Reachable: false}, nil
	}
	return apiserver.DatabaseHealth{
		Reachable: true, SchemaVersion: &database.SchemaVersion, SizeBytes: &database.SizeBytes,
		ConnectionsInUse: &database.ConnectionsInUse, ConnectionsMax: &database.ConnectionsMax,
	}, nil
}

// schedulerHealth reports the last heartbeat and the next scheduled scan.
func schedulerHealth(
	ctx context.Context, q *db.Queries, sources []db.Source,
) (apiserver.SchedulerHealth, error) {
	health := apiserver.SchedulerHealth{State: apiserver.SchedulerHealthStateNeverStarted}
	status, err := q.GetWorkerStatus(ctx)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return health, fmt.Errorf("read the scheduler status: %w", err)
	default:
		health.LastHeartbeatAt = &status.HeartbeatAt
		health.State = apiserver.SchedulerHealthStateRunning
		if time.Since(status.HeartbeatAt) > staleHeartbeat {
			health.State = apiserver.SchedulerHealthStateNotResponding
		}
	}
	health.NextScheduledScanAt, err = nextScheduledScan(ctx, q, sources)
	return health, err
}

func nextScheduledScan(
	ctx context.Context, q *db.Queries, sources []db.Source,
) (*time.Time, error) {
	plan, err := loadScheduling(ctx, q)
	if err != nil {
		return nil, err
	}
	var first *time.Time
	for _, row := range sources {
		next := scheduleOf(row, plan).NextScanAt
		if next != nil && (first == nil || next.Before(*first)) {
			first = next
		}
	}
	return first, nil
}

// sourceHealth reports the latest run of each source, what it did not read,
// which removals are held and why the last attempt failed. Held units include
// instances whose removal an earlier run held.
func sourceHealth(
	ctx context.Context, q *db.Queries, sources []db.Source,
) ([]apiserver.SourceHealth, error) {
	runs, err := latestRuns(ctx, q)
	if err != nil {
		return nil, err
	}
	retirements, err := heldRetirements(ctx, q)
	if err != nil {
		return nil, err
	}
	counts, err := credentialCounts(ctx, q)
	if err != nil {
		return nil, err
	}
	areas, err := sourceAreas(ctx, q)
	if err != nil {
		return nil, err
	}
	health := make([]apiserver.SourceHealth, 0, len(sources))
	for _, row := range sources {
		source, err := sourceHealthOf(row, runs[row.ID])
		if err != nil {
			return nil, err
		}
		source.HeldUnits = withHeldRetirements(source.HeldUnits, retirements[row.ID])
		source.ExpiredCredentials = counts[row.ID].Expired
		source.ExpiringCredentials = counts[row.ID].Expiring
		// An empty list, never null.
		source.Areas = append([]apiserver.SourceArea{}, areas[row.ID]...)
		health = append(health, source)
	}
	return health, nil
}

// heldRetirements returns the instances, such as vaults, whose removal is still
// held by the deletion threshold.
func heldRetirements(ctx context.Context, q *db.Queries) (map[uuid.UUID][]string, error) {
	rows, err := q.HeldRetirements(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the held retirements: %w", err)
	}
	held := map[uuid.UUID][]string{}
	for _, row := range rows {
		held[row.SourceID] = append(held[row.SourceID], row.Unit)
	}
	return held, nil
}

// Adds them to the held units, without duplicates.
func withHeldRetirements(held, retirements []string) []string {
	if len(retirements) == 0 {
		return held
	}
	held = append(held, retirements...)
	slices.Sort(held)
	return slices.Compact(held)
}

func latestRuns(ctx context.Context, q *db.Queries) (map[uuid.UUID]db.LatestRunsRow, error) {
	latest, err := q.LatestRuns(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the latest runs: %w", err)
	}
	runs := make(map[uuid.UUID]db.LatestRunsRow, len(latest))
	for _, run := range latest {
		runs[run.SourceID] = run
	}
	return runs, nil
}

// Open findings about expired and expiring credentials, per source.
func credentialCounts(
	ctx context.Context, q *db.Queries,
) (map[uuid.UUID]db.OpenCredentialFindingsRow, error) {
	credentials, err := q.OpenCredentialFindings(ctx)
	if err != nil {
		return nil, fmt.Errorf("count expired credentials: %w", err)
	}
	counts := make(map[uuid.UUID]db.OpenCredentialFindingsRow, len(credentials))
	for _, count := range credentials {
		counts[count.SourceID] = count
	}
	return counts, nil
}

func sourceHealthOf(
	row db.Source, run db.LatestRunsRow,
) (apiserver.SourceHealth, error) {
	health := apiserver.SourceHealth{
		Id: row.ID, Name: row.Name, Integration: row.Integration,
		UnitsNotComplete: []apiserver.UnitCoverage{}, HeldUnits: []string{},
	}
	if run.ID == uuid.Nil {
		return health, nil
	}
	health.LatestRun = &struct {
		FinishedAt *time.Time `json:"finished_at,omitempty"`
		Id         uuid.UUID  `json:"id"`
		State      string     `json:"state"`
	}{Id: run.ID, State: run.State, FinishedAt: timePointer(run.FinishedAt.Time, run.FinishedAt.Valid)}
	if run.AttemptError.Valid {
		health.Problem = &run.AttemptError.String
	}
	var coverage []apiserver.UnitCoverage
	if len(run.Coverage) > 0 {
		if err := json.Unmarshal(run.Coverage, &coverage); err != nil {
			return health, fmt.Errorf("decode the coverage of run %s: %w", run.ID, err)
		}
	}
	for _, unit := range coverage {
		if unit.Status != apiserver.UnitCoverageStatusComplete {
			health.UnitsNotComplete = append(health.UnitsNotComplete, unit)
		}
		if unit.Reconciliation == apiserver.HeldByDeletionThreshold {
			health.HeldUnits = append(health.HeldUnits, unit.Unit)
		}
	}
	return health, nil
}

// nil if the conflict is not about a run.
func (c conflictError) runID() *uuid.UUID {
	if c.run == uuid.Nil {
		return nil
	}
	return &c.run
}
