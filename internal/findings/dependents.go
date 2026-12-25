package findings

import (
	"context"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/store/db"
)

// Dependent is a set of identities in another source that must be evaluated
// again, because a run changed their grants or usage. Run is that source's
// latest finished run.
type Dependent struct {
	Source      uuid.UUID
	Integration string
	Run         uuid.UUID
	Keys        []string
}

// Dependents returns the identities in other sources that need to be evaluated
// again after the run. These are:
//
//   - identities in changed, whose grants or usage the run stored, changed
//     or marked absent
//   - identities whose grants or usage now count, or have a new reference
//     time, because the run completed their unit
//
// Only these are evaluated, so that a large import does not evaluate the whole
// workspace.
func Dependents(ctx context.Context, q *db.Queries, run Run, changed []string) (
	[]Dependent, error,
) {
	counted, err := q.SubjectsCountedFromRun(ctx, db.SubjectsCountedFromRunParams{
		SourceID: run.Source, RunID: run.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("read the identities whose grants or usage the run completed: %w",
			err)
	}
	return dependentsOf(ctx, q, run.Source, append(counted, changed...))
}

// SourceDependents returns the identities in other sources whose checks use
// this source's grants or usage. Call it before deleting the source, because
// its records are hidden afterwards.
func SourceDependents(ctx context.Context, q *db.Queries, source uuid.UUID) (
	[]Dependent, error,
) {
	counted, err := q.SubjectsCountedInSource(ctx, source)
	if err != nil {
		return nil, fmt.Errorf("read the identities whose grants or usage source %s records: %w",
			source, err)
	}
	return dependentsOf(ctx, q, source, counted)
}

// dependentsOf finds which other sources record these identities.
func dependentsOf(ctx context.Context, q *db.Queries, source uuid.UUID, keys []string) (
	[]Dependent, error,
) {
	keys = slices.Compact(slices.Sorted(slices.Values(keys)))
	if len(keys) == 0 {
		return nil, nil
	}
	rows, err := q.DependentIdentities(ctx, db.DependentIdentitiesParams{
		SourceID: source, Keys: keys,
	})
	if err != nil {
		return nil, fmt.Errorf("find other sources' identities that read the grants or usage "+
			"of %s: %w", source, err)
	}
	var dependents []Dependent
	for _, row := range rows {
		last := len(dependents) - 1
		if last < 0 || dependents[last].Source != row.SourceID {
			dependents = append(dependents, Dependent{
				Source: row.SourceID, Integration: row.Integration, Run: row.RunID,
			})
			last++
		}
		dependents[last].Keys = append(dependents[last].Keys, row.Key)
	}
	return dependents, nil
}
