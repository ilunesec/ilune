package ingest

import (
	"context"
	"fmt"
	"slices"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// unseen holds the fan-out instances that an earlier run had and this run did not
// assert, although it listed their kind completely.
type unseen struct {
	// units are all the unseen instances, including retired ones.
	units []record.Unit
	// retiring are the unseen instances that are not retired yet, by kind.
	retiring map[string][]record.Unit
	// active counts the instances that are not retired yet, seen or not, by kind.
	active map[string]int64
	// held are the instances that the deletion threshold did not let the run
	// retire.
	held []record.Unit
	// lastListed is the number of the run that last asserted each instance in
	// retiring.
	lastListed map[record.Unit]int64
	// lastRetired is the number of the latest run that retired an instance, by
	// kind.
	lastRetired map[string]int64
	// absent are the retired instances whose records were marked absent.
	// absentEvents and subjects come from that marking. The run adds them to its
	// counts after the transaction commits.
	absent       []record.Unit
	absentEvents int
	subjects     []string
}

// settleUnseen finds the instances the run did not see, and retires them if the
// run may be reconciled. Retired instances are left out of area coverage. Their
// records stay unchanged unless their kind marks them absent (marksAbsent).
// Finding and retiring happen in one transaction. If the run retires nothing, the
// list is only information, so a failure to make it is logged and does not fail
// the run.
func (s *Service) settleUnseen(
	ctx context.Context, r *run, f finalisation, outcome record.Outcome,
) (unseen, error) {
	if outcome == record.OutcomeFailed || !requestsWholeKind(f.scope) {
		return unseen{}, nil
	}
	found, err := s.retireUnseen(ctx, r, f, reconcilable(outcome))
	switch {
	case err == nil:
		r.events[EventAbsent] += found.absentEvents
		for _, key := range found.subjects {
			r.subjects[key] = true
		}
		return found, nil
	case !reconcilable(outcome):
		s.logger().Warn("list the fan-out instances this run no longer saw",
			"run", r.id, "error", err)
		return unseen{}, nil
	default:
		return unseen{}, fmt.Errorf("settle the fan-out instances this run no longer saw: %w", err)
	}
}

func (s *Service) retireUnseen(
	ctx context.Context, r *run, f finalisation, retiring bool,
) (unseen, error) {
	var found unseen
	err := s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		var err error
		found, err = unseenUnits(ctx, q, r, f)
		if err != nil || !retiring {
			return err
		}
		if err := checkScanner(ctx, q, r); err != nil {
			return err
		}
		return found.retire(ctx, q, r, f)
	})
	return found, err
}

// retire retires the unseen instances, one kind at a time. The deletion threshold
// holds a kind if it would retire every active instance, or more than a quarter
// of them and at least thresholdMinimum. The override skips the threshold.
//
// Held instances stay in their area and are stored as held, so that coverage
// shows them until a later run retires or lists them. If retiring an instance
// marks its records absent (marksAbsent), holding it keeps the records present
// too.
func (u *unseen) retire(ctx context.Context, q *db.Queries, r *run, f finalisation) error {
	units, gone := u.split(f)
	if err := u.hold(ctx, q, r); err != nil {
		return err
	}
	if len(units) == 0 {
		return nil
	}
	err := q.RetireUnits(ctx, db.RetireUnitsParams{RunID: r.id, SourceID: r.source, Units: units})
	if err != nil {
		return fmt.Errorf("retire the instances: %w", err)
	}
	return u.markAbsent(ctx, q, r, gone)
}

// split adds the instances that the threshold holds to held. It returns the
// instances to retire, and those of them whose records must be marked absent.
func (u *unseen) split(f finalisation) (units []string, gone []record.Unit) {
	for kind, instances := range u.retiring {
		if thresholdHolds(int64(len(instances)), u.active[kind]) && !f.override {
			u.held = append(u.held, instances...)
			continue
		}
		for _, unit := range instances {
			units = append(units, string(unit))
			if u.marksAbsent(f, kind, unit) {
				gone = append(gone, unit)
			}
		}
	}
	slices.Sort(u.held)
	slices.Sort(gone)
	return units, gone
}

// marksAbsent reports whether retiring the instance also marks its records
// absent. Its kind must say that an unlisted instance is gone, and othersStayed
// must be true.
func (u *unseen) marksAbsent(f finalisation, id string, unit record.Unit) bool {
	kind, ok := kindByID(f.meta.Units, id)
	return ok && kind.AbsentWhenUnlisted && u.othersStayed(f, kind, unit)
}

// othersStayed reports whether unit left the listing on its own. If it left
// together with something else, it may only have become invisible. An example is
// a vault in a subscription the connector can no longer see.
//
// It checks the other fan-out kinds that have the same discovery unit and do not
// say that an unlisted instance is gone. For each of them:
//   - the run must have requested every instance
//   - every instance that is not retired must be listed by this run
//   - no instance may still be retired by a run later than the one that last
//     listed unit
func (u *unseen) othersStayed(f finalisation, kind sdk.UnitKind, unit record.Unit) bool {
	for _, other := range f.meta.Units {
		if !other.Fanout || other.AbsentWhenUnlisted || other.DiscoveredBy != kind.DiscoveredBy {
			continue
		}
		lost := len(u.retiring[other.ID]) > 0 || u.lastRetired[other.ID] > u.lastListed[unit]
		if !f.scope[other.Instance()] || lost {
			return false
		}
	}
	return true
}

func kindByID(kinds []sdk.UnitKind, id string) (sdk.UnitKind, bool) {
	for _, kind := range kinds {
		if kind.ID == id {
			return kind, true
		}
	}
	return sdk.UnitKind{}, false
}

// markAbsent marks the records of the gone instances absent and records an event
// for each.
func (u *unseen) markAbsent(ctx context.Context, q *db.Queries, r *run, gone []record.Unit) error {
	events, subjects := 0, []string{}
	for _, unit := range gone {
		marked, err := q.MarkUnitUnseenAbsent(ctx, db.MarkUnitUnseenAbsentParams{
			SourceID: r.source, Unit: string(unit), Sequence: r.sequence, RunID: r.id,
		})
		if err != nil {
			return fmt.Errorf("mark the records of retired instance %s absent: %w", unit, err)
		}
		events += int(marked.Events)
		subjects = append(subjects, marked.Subjects...)
	}
	u.absent, u.absentEvents, u.subjects = gone, events, subjects
	return nil
}

func (u *unseen) hold(ctx context.Context, q *db.Queries, r *run) error {
	if len(u.held) == 0 {
		return nil
	}
	held := make([]string, 0, len(u.held))
	for _, unit := range u.held {
		held = append(held, string(unit))
	}
	err := q.HoldRetirements(ctx, db.HoldRetirementsParams{
		RunID: r.id, SourceID: r.source, Units: held,
	})
	if err != nil {
		return fmt.Errorf("record the held retirements: %w", err)
	}
	return nil
}

// unseenUnits finds the instances that the source had and this run did not
// assert. It includes a kind only if the discovery unit was complete, because
// only then does a missing instance mean that the source does not list it.
func unseenUnits(ctx context.Context, q *db.Queries, r *run, f finalisation) (unseen, error) {
	listed := listedUnits(f.received.assertions)
	known, err := q.ListSourceUnits(ctx, r.source)
	if err != nil {
		return unseen{}, fmt.Errorf("list the source's units: %w", err)
	}
	found := unseen{
		retiring: map[string][]record.Unit{}, active: map[string]int64{},
		lastListed: map[record.Unit]int64{}, lastRetired: map[string]int64{},
	}
	for _, row := range known {
		found.add(f, listed, row)
	}
	return found, nil
}

func (u *unseen) add(f finalisation, listed map[record.Unit]bool, row db.ListSourceUnitsRow) {
	unit := record.Unit(row.Unit)
	kind, ok := f.meta.UnitKindOf(unit)
	switch {
	case ok && row.Retired:
		u.lastRetired[kind.ID] = max(u.lastRetired[kind.ID], row.RetiredSequence)
	case ok:
		u.active[kind.ID]++
	}
	if !isUnseen(f, listed, unit) {
		return
	}
	u.units = append(u.units, unit)
	if !row.Retired {
		u.retiring[kind.ID] = append(u.retiring[kind.ID], unit)
		u.lastListed[unit] = row.LastSequence
	}
}

// listedUnits returns each asserted unit and whether it was complete.
func listedUnits(assertions []record.Assertion) map[record.Unit]bool {
	listed := map[record.Unit]bool{}
	for _, assertion := range assertions {
		listed[assertion.Unit] = assertion.Status == record.StatusComplete || listed[assertion.Unit]
	}
	return listed
}
