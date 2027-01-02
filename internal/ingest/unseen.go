package ingest

import (
	"context"
	"fmt"
	"slices"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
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
}

// settleUnseen finds the instances the run did not see, and retires them if the
// run may be reconciled. Retired instances are left out of area coverage. Their
// records stay unchanged, because an instance that is not listed may only have
// become invisible. Finding and retiring happen in one transaction. If the run
// retires nothing, the list is only information, so a failure to make it is
// logged and does not fail the run.
func (s *Service) settleUnseen(
	ctx context.Context, r *run, f finalisation, outcome record.Outcome,
) (unseen, error) {
	if outcome == record.OutcomeFailed || !requestsWholeKind(f.scope) {
		return unseen{}, nil
	}
	found, err := s.retireUnseen(ctx, r, f, reconcilable(outcome))
	switch {
	case err == nil:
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
// shows them until a later run retires or lists them.
func (u *unseen) retire(ctx context.Context, q *db.Queries, r *run, f finalisation) error {
	units := u.split(f)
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
	return nil
}

// split adds the instances that the threshold holds to held, and returns the
// instances to retire.
func (u *unseen) split(f finalisation) []string {
	var units []string
	for kind, instances := range u.retiring {
		if thresholdHolds(int64(len(instances)), u.active[kind]) && !f.override {
			u.held = append(u.held, instances...)
			continue
		}
		for _, unit := range instances {
			units = append(units, string(unit))
		}
	}
	slices.Sort(u.held)
	return units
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
	found := unseen{retiring: map[string][]record.Unit{}, active: map[string]int64{}}
	for _, row := range known {
		found.add(f, listed, row)
	}
	return found, nil
}

func (u *unseen) add(f finalisation, listed map[record.Unit]bool, row db.ListSourceUnitsRow) {
	unit := record.Unit(row.Unit)
	kind, ok := f.meta.UnitKindOf(unit)
	if ok && !row.Retired {
		u.active[kind.ID]++
	}
	if !isUnseen(f, listed, unit) {
		return
	}
	u.units = append(u.units, unit)
	if !row.Retired {
		u.retiring[kind.ID] = append(u.retiring[kind.ID], unit)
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
