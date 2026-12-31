package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/experimental"
	"github.com/ilunesec/ilune/internal/findings"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// The deletion threshold holds the reconciliation of a unit if it would mark
// absent:
//   - every present record, or
//   - more than a quarter of the present records, and at least thresholdMinimum
//     of them
const (
	thresholdMinimum  = 20
	thresholdFraction = 0.25
)

// finaliseTimeout limits finalisation, which goes on after the caller has gone.
const finaliseTimeout = 10 * time.Minute

type finalisation struct {
	meta sdk.Metadata
	// scope is what the header requested.
	scope    scopeSet
	received received
	problem  error
	override bool
}

// finalise works out the outcome, reconciles each complete unit and marks the run
// finished. It also finishes a run that failed.
func (s *Service) finalise(ctx context.Context, r *run, f finalisation) (Result, error) {
	// An unfinished run blocks every later upload of its source, so finish it
	// even if the caller disconnects or cancels.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finaliseTimeout)
	defer cancel()
	refused := s.scannerMayReconcile(ctx, r)
	if refused != nil {
		// The scanner may not speak for the source, so ignore its assertions.
		// Each unit keeps the status from its last allowed run.
		f.problem = errors.Join(f.problem, refused)
		f.received.assertions = nil
	}
	result := Result{
		Run: r.id, Records: total(f.received.counts), Warnings: f.received.warningLines,
		Overridden: f.override,
	}
	if f.problem != nil {
		result.Problem = f.problem.Error()
		result.Outcome = record.OutcomeFailed
	} else {
		result.Outcome = deriveOutcome(f.received, f.meta)
	}
	for _, assertion := range f.received.assertions {
		unit, err := s.settleUnit(ctx, r, f, assertion, result.Outcome)
		if err != nil {
			return s.failSettling(ctx, r, f, result, err)
		}
		result.Coverage = append(result.Coverage, unit)
	}
	notListed, err := s.settleNotListed(ctx, r, f)
	if err != nil {
		return s.failSettling(ctx, r, f, result, err)
	}
	result.Coverage = append(result.Coverage, notListed...)
	unseen, err := s.settleUnseen(ctx, r, f, result.Outcome)
	if err != nil {
		return s.failSettling(ctx, r, f, result, err)
	}
	result.Unseen, result.UnseenHeld, result.UnseenAbsent = unseen.units, unseen.held, unseen.absent
	result.Events = r.eventCounts()
	result.Statistics = statistics(f.received, r.events)
	result.Statistics.OwnerStatesUnread = f.received.owners.unread(result.Outcome)
	if err := s.finishRun(ctx, r, result, s.finishedAt(r, f.received)); err != nil {
		return result, err
	}
	s.refreshStatistics(ctx, r)
	s.evaluateFindings(ctx, r, f.meta)
	return result, refused
}

// scannerMayReconcile checks that the scanner may still upload, before anything
// is reconciled. A token can be revoked while the stream is read. The run then
// fails, marks no record absent, retires no instance, and finalise returns the
// error. The run also fails if the check itself fails, because the token might be
// revoked. Each later reconciliation checks again.
func (s *Service) scannerMayReconcile(ctx context.Context, r *run) error {
	if r.scannerToken == uuid.Nil {
		return nil
	}
	return s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		return checkScanner(ctx, q, r)
	})
}

// failSettling ends a run as failed because its coverage could not be recorded.
// Units that were already reconciled stay reconciled.
func (s *Service) failSettling(
	ctx context.Context, r *run, f finalisation, result Result, err error,
) (Result, error) {
	result.Outcome = record.OutcomeFailed
	result.Problem = "settling coverage failed: " + err.Error()
	result.Events = r.eventCounts()
	result.Statistics = statistics(f.received, r.events)
	return result, errors.Join(err, s.finishRun(ctx, r, result, s.finishedAt(r, f.received)))
}

const (
	// Query plans made from old statistics can be many times slower. A run
	// therefore updates the statistics itself, without waiting for autovacuum, if
	// it:
	//   - stores records in a unit that was never complete, or
	//   - changes at least analyzeAfterShare of the records, so that a large
	//     inventory is not analysed after every small scan, or
	//   - changes at least analyzeAfterChanges records
	analyzeAfterShare   = 0.1
	analyzeAfterChanges = 10_000
	// analyzeTimeout limits one update, which may wait for another run's update.
	// After a run, this leaves time to evaluate the findings afterwards.
	analyzeTimeout = time.Minute
)

// inventoryStatistics is an interface so that tests can make the statistics fail.
type inventoryStatistics interface {
	RecordsEstimate(ctx context.Context) (int64, bool, error)
	AnalyzeInventory(ctx context.Context) error
}

func (s *Service) inventoryStatistics() inventoryStatistics {
	if s.statistics != nil {
		return s.statistics
	}
	return s.Store
}

// refreshStatistics updates the statistics if this run may have made them out of
// date. It runs before the findings are evaluated.
func (s *Service) refreshStatistics(ctx context.Context, r *run) {
	// Every appeared record is already counted in inserted. A first scan records
	// no events.
	changed := r.inserted + r.events[EventChanged] + r.events[EventAbsent] +
		r.events[EventReappeared]
	s.updateStatistics(ctx, r, changed, r.storedFirstRecords())
}

// refreshEarlyStatistics updates statistics that are far too old for the first
// batch's new records, before the other batches are stored. PostgreSQL can keep
// the plan it made for a foreign key check while records was empty, until an
// update makes it plan again. sequence is the number of the batch just stored.
func (s *Service) refreshEarlyStatistics(ctx context.Context, r *run, sequence int) {
	if sequence != 0 {
		return
	}
	// Only new records make the table outgrow its statistics.
	s.updateStatistics(ctx, r, r.inserted, false)
}

// updateStatistics updates the statistics if statisticsStale says so. A failure
// is only logged, because autovacuum updates them later.
func (s *Service) updateStatistics(ctx context.Context, r *run, changed int, first bool) {
	if changed == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, analyzeTimeout)
	defer cancel()
	statistics := s.inventoryStatistics()
	rows, known, err := statistics.RecordsEstimate(ctx)
	if err != nil {
		// If the size is unknown, update the statistics rather than risk old
		// ones.
		s.logger().Warn("read the inventory's size to judge its statistics",
			"run", r.id, "error", err)
		known = false
	}
	if !statisticsStale(changed, first, rows, known) {
		return
	}
	if err := statistics.AnalyzeInventory(ctx); err != nil {
		s.logger().Warn("update the inventory's statistics", "run", r.id, "changed", changed,
			"error", err)
	}
}

// statisticsStale reports whether the statistics need an update:
//   - changed is the number of records the run changed
//   - first is true if the run stored records in a unit that was never complete
//   - rows is the number of records the statistics counted
//   - known is false if they were never gathered or could not be read
func statisticsStale(changed int, first bool, rows int64, known bool) bool {
	if first || !known {
		return true
	}
	return changed >= analyzeAfterChanges || float64(changed) >= analyzeAfterShare*float64(rows)
}

// storedFirstRecords reports whether the run stored new records in a unit that
// was never complete, such as any unit of a new source. The statistics may know
// nothing about these records, even if they are a small share of the table.
func (r *run) storedFirstRecords() bool {
	for _, baseline := range r.baseline {
		if baseline {
			return true
		}
	}
	return false
}

// evaluateFindings evaluates the findings of this source. It then evaluates
// identities in other sources whose grants or usage the run changed. The run has
// already taken effect, so a failure is only logged. The next run of each source
// evaluates again.
func (s *Service) evaluateFindings(ctx context.Context, r *run, meta sdk.Metadata) {
	run := findings.Run{Workspace: r.workspace, Source: r.source, ID: r.id, Meta: meta}
	err := s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		_, err := findings.Evaluate(ctx, q, run)
		return err
	})
	if err != nil {
		s.logger().Error("evaluate findings after a run", "run", r.id, "error", err)
	}
	s.evaluateRunDependents(ctx, r, run)
}

func (s *Service) evaluateRunDependents(ctx context.Context, r *run, run findings.Run) {
	var dependents []findings.Dependent
	err := s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		var err error
		dependents, err = findings.Dependents(ctx, q, run, r.changedSubjects())
		return err
	})
	if err != nil {
		s.logger().Error("find the identities of other sources to evaluate after a run",
			"run", r.id, "error", err)
		return
	}
	s.EvaluateDependents(ctx, r.workspace, dependents, slog.String("run", r.id.String()))
}

// EvaluateDependents evaluates the findings of identities in other sources, after
// their grants or usage changed. Each source has its own transaction, so one
// failure does not stop the others. The change has already taken effect, so a
// failure is logged with cause and not returned. The next run of each source
// evaluates again.
func (s *Service) EvaluateDependents(
	ctx context.Context, workspace uuid.UUID, dependents []findings.Dependent, cause slog.Attr,
) {
	for _, dependent := range dependents {
		if err := s.evaluateDependent(ctx, workspace, dependent); err != nil {
			s.logger().Error("evaluate another source's findings", cause,
				"source", dependent.Source, "identities", len(dependent.Keys), "error", err)
		}
	}
}

func (s *Service) evaluateDependent(
	ctx context.Context, workspace uuid.UUID, dependent findings.Dependent,
) error {
	meta, ok := s.Metadata(dependent.Integration)
	if !ok {
		return errors.New(cmp.Or(experimental.Missing(dependent.Integration), fmt.Sprintf(
			"the source uses integration %q, which this control plane does not have",
			dependent.Integration)))
	}
	return s.Store.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		_, err := findings.Evaluate(ctx, q, findings.Run{
			Workspace: workspace, Source: dependent.Source, ID: dependent.Run, Meta: meta,
			Keys: dependent.Keys,
		})
		return err
	})
}

// requestsWholeKind reports whether the scan asked for every instance of a
// fan-out kind (kind/*). Only then can an instance go unseen.
func requestsWholeKind(scope scopeSet) bool {
	for unit := range scope {
		if isWholeKind(unit) {
			return true
		}
	}
	return false
}

// isUnseen reports whether an instance is unseen: the run requested its whole
// kind and listed that kind completely, but did not assert the instance.
func isUnseen(f finalisation, listed map[record.Unit]bool, unit record.Unit) bool {
	kind, ok := f.meta.UnitKindOf(unit)
	if !ok || !kind.Fanout || !f.scope[kind.Instance()] {
		return false
	}
	discovery, ok := f.meta.DiscoveryOf(kind)
	_, asserted := listed[unit]
	return ok && !asserted && listed[discovery.Instance()]
}

// finishedAt returns the finish time to store for the run. Files of scans that
// started before this time are refused later. It is:
//   - the trailer's time, which is when the scan ran and not when it was imported
//   - the scan's start if the stream broke off before its trailer, so that the
//     same file can be sent again
//   - never later than now, so that a source with a fast clock cannot block later
//     uploads
func (s *Service) finishedAt(r *run, got received) time.Time {
	finished := r.started
	if got.trailer != nil {
		finished = got.trailer.FinishedAt
	}
	if now := s.now(); finished.After(now) {
		return now
	}
	return finished.UTC()
}

func total(counts map[record.Type]int) int {
	sum := 0
	for _, count := range counts {
		sum += count
	}
	return sum
}

var dataTypes = []record.Type{
	record.TypeIdentity, record.TypeCredential, record.TypeSecretEntry,
	record.TypeRelationship, record.TypeUsage,
}

// verifyTrailer checks that the trailer exists and matches what arrived, and that
// every requested unit was asserted.
func verifyTrailer(got received, scope []record.Unit) error {
	if got.trailer == nil {
		return errors.New("the stream has no trailer, so it may be incomplete")
	}
	for _, recordType := range dataTypes {
		if got.trailer.Records[recordType] != got.counts[recordType] {
			return fmt.Errorf("the trailer counts %d %s records, but %d arrived",
				got.trailer.Records[recordType], recordType, got.counts[recordType])
		}
	}
	if got.trailer.Warnings != got.warnings {
		return fmt.Errorf("the trailer counts %d warnings, but the warning lines count %d",
			got.trailer.Warnings, got.warnings)
	}
	if !slices.Equal(sortedAssertions(got.trailer.Coverage), sortedAssertions(got.assertions)) {
		return errors.New("the trailer's coverage differs from the coverage lines in the stream")
	}
	return assertedAll(got.asserted, scope)
}

// assertedAll refuses a stream that leaves out a requested unit, because the
// outcome would then ignore that unit. Units asserted twice or not requested are
// refused earlier.
func assertedAll(asserted map[record.Unit]bool, scope []record.Unit) error {
	for _, unit := range scope {
		if !asserted[unit] && !isWholeKind(unit) {
			return fmt.Errorf("the stream asserts no coverage for requested unit %q", unit)
		}
	}
	return nil
}

// scopeSet holds the requested units as a set. The uploader chooses how many
// there are, so searching a list for every line would be too slow.
type scopeSet map[record.Unit]bool

func newScopeSet(scope []record.Unit) scopeSet {
	set := make(scopeSet, len(scope))
	for _, unit := range scope {
		set[unit] = true
	}
	return set
}

// requested reports whether the header asked for the unit. A fan-out instance is
// also requested if the header asked for its whole kind (kind/*).
func (s scopeSet) requested(kind sdk.UnitKind, unit record.Unit) bool {
	return s[unit] || kind.Fanout && s[kind.Instance()]
}

func isWholeKind(unit record.Unit) bool {
	return strings.HasSuffix(string(unit), "/*")
}

func sortedAssertions(assertions []record.Assertion) []record.Assertion {
	sorted := slices.Clone(assertions)
	slices.SortFunc(sorted, func(a, b record.Assertion) int {
		switch {
		case a.Unit < b.Unit:
			return -1
		case a.Unit > b.Unit:
			return 1
		default:
			return 0
		}
	})
	return sorted
}

// deriveOutcome works out the outcome from the assertions. The file's own outcome
// is not trusted, except to see that the scan was cancelled.
func deriveOutcome(got received, meta sdk.Metadata) record.Outcome {
	required := func(unit record.Unit) bool {
		kind, ok := meta.UnitKindOf(unit)
		return ok && kind.Required
	}
	cancelled := got.trailer.Outcome == record.OutcomeCancelled
	return record.DeriveOutcome(got.assertions, required, got.warnings, cancelled)
}

// reconcilable reports whether a run with this outcome may mark records absent.
func reconcilable(outcome record.Outcome) bool {
	switch outcome {
	case record.OutcomeComplete, record.OutcomeCompleteWithWarnings, record.OutcomePartial:
		return true
	case record.OutcomeFailed, record.OutcomeCancelled:
		return false
	default:
		return false
	}
}

// settleUnit reconciles one unit, if allowed, and records its status. Each unit
// has its own transaction.
func (s *Service) settleUnit(
	ctx context.Context, r *run, f finalisation, assertion record.Assertion,
	outcome record.Outcome,
) (UnitResult, error) {
	result := UnitResult{
		Unit: assertion.Unit, Status: assertion.Status, Reason: assertion.Reason,
		Cause: assertion.Cause,
	}
	err := s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		if !reconcilable(outcome) {
			result.Reconciliation = ReconciliationRunNotReconcilable
			return r.recordUnreconciled(ctx, q, assertion, f.problem == nil)
		}
		completeRun := pgtype.UUID{}
		if assertion.Status == record.StatusComplete {
			completeRun = pgtype.UUID{Bytes: r.id, Valid: true}
			if err := r.reconcile(ctx, q, &result, f.override); err != nil {
				return err
			}
		} else {
			result.Reconciliation = ReconciliationUnitIncomplete
		}
		return q.SetUnitStatus(ctx, db.SetUnitStatusParams{
			WorkspaceID: r.workspace, SourceID: r.source, Unit: string(assertion.Unit),
			RunID: r.id, Status: string(assertion.Status), CompleteRun: completeRun,
		})
	})
	if err != nil {
		return result, fmt.Errorf("settle unit %s: %w", assertion.Unit, err)
	}
	return result, nil
}

// recordUnreconciled records a unit of a run that may not be reconciled. Such a
// run never makes a unit complete, and it leaves what earlier runs established:
// the last complete read, a retirement, a held removal and the run that last
// asserted the unit.
//
// If the stream was valid, its report that a unit was not read is true, for
// example after a failed sign-in, so the unit takes that status. A broken or
// refused upload tells nothing, so it changes no unit that has a status.
//
// A unit without one still gets a row, so that a new instance is not missing
// from its area. If the run claims it is complete, it is stored as failed.
func (r *run) recordUnreconciled(
	ctx context.Context, q *db.Queries, assertion record.Assertion, valid bool,
) error {
	status, claimed := assertion.Status, assertion.Status == record.StatusComplete
	if claimed {
		status = record.StatusFailed
	}
	return q.SetUnreconciledUnitStatus(ctx, db.SetUnreconciledUnitStatusParams{
		WorkspaceID: r.workspace, SourceID: r.source, Unit: string(assertion.Unit),
		RunID: r.id, Status: string(status), Lower: valid && !claimed,
	})
}

// reconcile marks absent the records of the unit that the run did not see, unless
// the deletion threshold holds it. Absent does not mean deleted. It first checks
// that the scanner may still upload. It uses two statements however many records
// there are.
func (r *run) reconcile(
	ctx context.Context, q *db.Queries, result *UnitResult, override bool,
) error {
	if err := checkScanner(ctx, q, r); err != nil {
		return err
	}
	unit := string(result.Unit)
	counts, err := q.CountUnitPresence(ctx, db.CountUnitPresenceParams{
		SourceID: r.source, Unit: unit, Sequence: r.sequence,
	})
	if err != nil {
		return err
	}
	result.Absent = int(counts.Unseen)
	if thresholdHolds(counts.Unseen, counts.Present) && !override {
		result.Reconciliation = ReconciliationHeldByThreshold
		return nil
	}
	marked, err := q.MarkUnitUnseenAbsent(ctx, db.MarkUnitUnseenAbsentParams{
		SourceID: r.source, Unit: unit, Sequence: r.sequence, RunID: r.id,
	})
	if err != nil {
		return err
	}
	result.Absent = int(marked.Absent)
	r.events[EventAbsent] += int(marked.Events)
	for _, key := range marked.Subjects {
		r.subjects[key] = true
	}
	result.Reconciliation = ReconciliationApplied
	return nil
}

func thresholdHolds(unseen, present int64) bool {
	if unseen > 0 && unseen == present {
		return true
	}
	return unseen >= thresholdMinimum && float64(unseen) > thresholdFraction*float64(present)
}

func (s *Service) finishRun(
	ctx context.Context, r *run, result Result, finishedAt time.Time,
) error {
	coverage, err := marshal(result.Coverage)
	if err != nil {
		return err
	}
	stats, err := marshal(result.Statistics)
	if err != nil {
		return err
	}
	lines := result.Warnings
	if lines == nil {
		lines = []record.Warning{}
	}
	warnings, err := marshal(lines)
	if err != nil {
		return err
	}
	attemptState, attemptError := "finished", pgtype.Text{}
	if result.Problem != "" {
		attemptState, attemptError = "failed", pgtype.Text{String: result.Problem, Valid: true}
	}
	return s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		err := q.FinishRun(ctx, db.FinishRunParams{
			ID: r.id, State: string(result.Outcome), Coverage: coverage, Statistics: stats,
			FinishedAt: pgtype.Timestamptz{Time: finishedAt, Valid: true},
		})
		if err != nil {
			return fmt.Errorf("finish the run: %w", err)
		}
		err = q.InsertRunWarnings(ctx, db.InsertRunWarningsParams{
			WorkspaceID: r.workspace, RunID: r.id, Warnings: warnings,
		})
		if err != nil {
			return fmt.Errorf("store the run's warnings: %w", err)
		}
		return q.FinishAttempt(ctx, db.FinishAttemptParams{
			ID: r.attempt, State: attemptState, Error: attemptError,
		})
	})
}
