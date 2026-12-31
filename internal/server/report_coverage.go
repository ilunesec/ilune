package server

import (
	"context"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Only runs in these states say what was read.
var finishedStates = []string{
	string(apiserver.RunStateComplete), string(apiserver.RunStateCompleteWithWarnings),
	string(apiserver.RunStatePartial),
}

// reportCoverage says what the latest scans read. It uses the same transaction
// as the report rows, so that both match.
func (h *handlers) reportCoverage(
	ctx context.Context, q *db.Queries,
) ([]apiserver.ReportCoverage, error) {
	sources, err := q.ListSources(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the sources: %w", err)
	}
	runs, err := latestRuns(ctx, q)
	if err != nil {
		return nil, err
	}
	areas, err := sourceAreas(ctx, q)
	if err != nil {
		return nil, err
	}
	holds, err := outstandingHolds(ctx, q)
	if err != nil {
		return nil, err
	}
	unreadOwners, err := ownerStatesUnread(ctx, q)
	if err != nil {
		return nil, err
	}
	coverage := make([]apiserver.ReportCoverage, 0, len(sources))
	for _, row := range sources {
		health, err := sourceHealthOf(row, runs[row.ID])
		if err != nil {
			return nil, err
		}
		source := sourceCoverage(health, areas[row.ID], holds[row.ID])
		source.AreasNotRead = append(source.AreasNotRead, h.neverCovered(row, areas[row.ID])...)
		source.OwnerStatesUnread = unreadOwners[row.ID]
		source.AreasKnown = h.knows(row.Integration)
		source.Complete = isComplete(source)
		coverage = append(coverage, source)
	}
	return coverage, nil
}

// outstandingHolds returns the units whose removals are still held. A scan of
// other units does not clear a hold.
func outstandingHolds(ctx context.Context, q *db.Queries) (map[uuid.UUID][]string, error) {
	rows, err := q.OutstandingHolds(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the held removals: %w", err)
	}
	holds := map[uuid.UUID][]string{}
	for _, row := range rows {
		holds[row.SourceID] = append(holds[row.SourceID], row.Unit)
	}
	return holds, nil
}

func (h *handlers) knows(integration string) bool {
	_, known := h.connectors(integration)
	return known
}

// neverCovered returns the areas that no scan has read yet.
func (h *handlers) neverCovered(row db.Source, covered []apiserver.SourceArea) []string {
	meta, known := h.connectors(row.Integration)
	if !known {
		return nil
	}
	var missing []string
	for _, unit := range meta.Units {
		seen := slices.ContainsFunc(covered, func(area apiserver.SourceArea) bool {
			return area.Area == unit.ID
		})
		if !seen {
			missing = append(missing, unit.ID)
		}
	}
	return missing
}

func sourceCoverage(
	health apiserver.SourceHealth, covered []apiserver.SourceArea, held []string,
) apiserver.ReportCoverage {
	coverage := apiserver.ReportCoverage{
		SourceId: health.Id, Source: health.Name, Integration: health.Integration,
		LatestRun: health.LatestRun, AreasNotRead: []string{},
		HeldUnits: append([]string{}, held...),
	}
	for _, area := range covered {
		if !area.Read {
			coverage.AreasNotRead = append(coverage.AreasNotRead, area.Area)
		}
	}
	return coverage
}

// isComplete reports whether the latest run finished, all areas are known and
// read, and no removals are held.
func isComplete(source apiserver.ReportCoverage) bool {
	run := source.LatestRun
	finished := run != nil && run.FinishedAt != nil && slices.Contains(finishedStates, run.State)
	return finished && source.AreasKnown && len(source.AreasNotRead) == 0 &&
		len(source.HeldUnits) == 0
}

// "complete" requires at least one source, and every source complete.
func coverageHeader(coverage []apiserver.ReportCoverage) string {
	if len(coverage) == 0 {
		return "incomplete"
	}
	for _, source := range coverage {
		if !source.Complete {
			return "incomplete"
		}
	}
	return "complete"
}
