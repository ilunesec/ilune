package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

type areaKey struct {
	source uuid.UUID
	area   string
}

type areaState struct {
	read    bool
	readAt  time.Time
	runID   uuid.UUID
	reasons []string
}

// sourceAreas returns every area that has been scanned in each source, as the
// last scan of that area found it. That is not always the latest run.
func sourceAreas(ctx context.Context, q *db.Queries) (map[uuid.UUID][]apiserver.SourceArea, error) {
	rows, err := q.AreaInstances(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the area instances: %w", err)
	}
	return groupAreas(rows), nil
}

// groupAreas groups area instances, such as one per subscription, into areas.
// An area counts as read only if every instance was read completely. Its read
// time is that of the oldest instance.
func groupAreas(rows []db.AreaInstancesRow) map[uuid.UUID][]apiserver.SourceArea {
	states := map[areaKey]*areaState{}
	var order []areaKey
	for _, row := range rows {
		area, _, _ := strings.Cut(row.Unit, "/")
		key := areaKey{source: row.SourceID, area: area}
		state := states[key]
		if state == nil {
			state = &areaState{read: true}
			states[key] = state
			order = append(order, key)
		}
		state.add(row)
	}
	areas := map[uuid.UUID][]apiserver.SourceArea{}
	for _, key := range order {
		areas[key.source] = append(areas[key.source], states[key].report(key.area))
	}
	return areas
}

// notReconciled means the scan reported the instance as complete, but its
// records could not be applied. No earlier run read it completely either.
const notReconciled = string(apiserver.RunNotReconcilable)

func (s *areaState) add(row db.AreaInstancesRow) {
	asserted := row.LastStatus == string(apiserver.UnitCoverageStatusComplete)
	completeAt := completedAt(row)
	if !asserted || !row.CompleteRun.Valid || completeAt.IsZero() {
		s.notRead(notReadReason(row.Reason, asserted))
		return
	}
	if s.readAt.IsZero() || completeAt.Before(s.readAt) {
		s.readAt = completeAt
		s.runID = row.CompleteRun.Bytes
	}
}

func (s *areaState) notRead(reason string) {
	s.read = false
	if reason != "" && !slices.Contains(s.reasons, reason) {
		s.reasons = append(s.reasons, reason)
	}
}

func notReadReason(reason string, asserted bool) string {
	if asserted {
		return notReconciled
	}
	return reason
}

// completedAt returns when the complete read finished. While its run is still
// finishing, it returns the start time. It is zero if neither is known.
func completedAt(row db.AreaInstancesRow) time.Time {
	if row.CompleteFinishedAt.Valid {
		return row.CompleteFinishedAt.Time
	}
	if row.CompleteStartedAt.Valid {
		return row.CompleteStartedAt.Time
	}
	return time.Time{}
}

func (s *areaState) report(area string) apiserver.SourceArea {
	reported := apiserver.SourceArea{Area: area, Read: s.read, Reasons: []string{}}
	if !s.read {
		reported.Reasons = append(reported.Reasons, s.reasons...)
		return reported
	}
	runID := openapi_types.UUID(s.runID)
	reported.ReadAt, reported.RunId = timePointer(s.readAt, true), &runID
	return reported
}
