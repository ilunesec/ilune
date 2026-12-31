package server

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

func listRuns(
	ctx context.Context, q *db.Queries, filter apiserver.ListRunsParams, after runCursor, size int32,
) ([]db.ScanRun, error) {
	scanner := optionalUUID(filter.ScannerId)
	if source := filter.SourceId; source != nil {
		return q.ListSourceRuns(ctx, db.ListSourceRunsParams{
			SourceID: *source, ScannerID: scanner,
			Before: after.Created, BeforeID: after.ID, PageSize: size,
		})
	}
	return q.ListRuns(ctx, db.ListRunsParams{
		ScannerID: scanner, Before: after.Created, BeforeID: after.ID, PageSize: size,
	})
}

// A cursor before the newest run.
func firstRunsPage() runCursor {
	return runCursor{Created: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), ID: uuid.Max}
}

// No cursor means the newest run.
func runsAfter(value *string) (runCursor, error) {
	if value == nil || *value == "" {
		return firstRunsPage(), nil
	}
	cursor, err := decodeCursor[runCursor](value)
	if err == nil && (cursor.Created.IsZero() || cursor.ID == uuid.Nil) {
		err = badRequestError{message: "after is not a cursor from a previous page"}
	}
	return cursor, err
}

// Runs are listed newest first, then by ID.
type runCursor struct {
	Created time.Time `json:"t"`
	ID      uuid.UUID `json:"i"`
}
