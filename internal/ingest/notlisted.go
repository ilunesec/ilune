package ingest

import (
	"context"
	"fmt"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// ReasonNotListed is the coverage reason for a fan-out instance that the run did
// not read because its discovery unit did not finish listing. An example is a Key
// Vault in an Azure subscription whose vault list could not be read.
const ReasonNotListed = "not_listed"

// settleNotListed marks fan-out instances as not read in this run. Without this
// they would keep their last status and look up to date. An instance is marked if
// all of these are true:
//   - the source has it and it is not retired
//   - the run requested every instance of its kind
//   - the run asserted the discovery unit, but not as complete
//   - the run did not assert the instance
//
// Its records and findings stay as they were, and it is not retired. It returns
// the coverage of the marked instances. A broken or refused upload marks none.
func (s *Service) settleNotListed(
	ctx context.Context, r *run, f finalisation,
) ([]UnitResult, error) {
	listed := listedUnits(f.received.assertions)
	kinds := unlistedKinds(f, listed)
	if f.problem != nil || len(kinds) == 0 {
		return nil, nil
	}
	var units []string
	err := s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		known, err := q.ListSourceUnits(ctx, r.source)
		if err != nil {
			return fmt.Errorf("list the source's units: %w", err)
		}
		units = notListed(f, kinds, listed, known)
		if len(units) == 0 {
			return nil
		}
		if err := checkScanner(ctx, q, r); err != nil {
			return err
		}
		return q.MarkUnitsNotListed(ctx, db.MarkUnitsNotListedParams{
			RunID: r.id, SourceID: r.source, Units: units,
		})
	})
	if err != nil {
		return nil, fmt.Errorf("record the instances this run's discovery did not list: %w", err)
	}
	coverage := make([]UnitResult, 0, len(units))
	for _, unit := range units {
		coverage = append(coverage, UnitResult{
			Unit: record.Unit(unit), Status: record.StatusSkipped, Reason: ReasonNotListed,
			Reconciliation: ReconciliationUnitIncomplete,
		})
	}
	return coverage, nil
}

// unlistedKinds returns the fan-out kinds that the run requested in full but
// whose discovery unit was not complete.
func unlistedKinds(f finalisation, listed map[record.Unit]bool) map[string]bool {
	kinds := map[string]bool{}
	for _, kind := range f.meta.Units {
		if !kind.Fanout || !f.scope[kind.Instance()] {
			continue
		}
		discovery, ok := f.meta.DiscoveryOf(kind)
		if !ok {
			continue
		}
		complete, asserted := listed[discovery.Instance()]
		if asserted && !complete {
			kinds[kind.ID] = true
		}
	}
	return kinds
}

func notListed(
	f finalisation, kinds map[string]bool, listed map[record.Unit]bool,
	known []db.ListSourceUnitsRow,
) []string {
	var units []string
	for _, row := range known {
		unit := record.Unit(row.Unit)
		kind, ok := f.meta.UnitKindOf(unit)
		if row.Retired || !ok || !kinds[kind.ID] {
			continue
		}
		if _, asserted := listed[unit]; !asserted {
			units = append(units, row.Unit)
		}
	}
	return units
}
