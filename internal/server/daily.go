package server

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

const (
	defaultDailyDays = 90
	maxDailyDays     = 90
)

// ListDailyCounts implements apiserver.StrictServerInterface.
func (h *handlers) ListDailyCounts(
	ctx context.Context, request apiserver.ListDailyCountsRequestObject,
) (apiserver.ListDailyCountsResponseObject, error) {
	days := defaultDailyDays
	if request.Params.Days != nil {
		days = *request.Params.Days
	}
	if days < 1 || days > maxDailyDays {
		return nil, badRequestError{message: fmt.Sprintf("days must be between 1 and %d",
			maxDailyDays)}
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	since := pgtype.Date{Time: today.AddDate(0, 0, 1-days), Valid: true}
	counts := apiserver.ListDailyCounts200JSONResponse{}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.ListDailyCounts(ctx, since)
		if err != nil {
			return fmt.Errorf("list daily counts since %s: %w", since.Time.Format(time.DateOnly), err)
		}
		for _, row := range rows {
			counts = append(counts, apiserver.DailyCounts{
				SourceId: row.SourceID, Day: openapi_types.Date{Time: row.Day.Time},
				Identities: int(row.Identities), High: int(row.High), Medium: int(row.Medium),
				Low: int(row.Low), Privileged: int(row.Privileged), Agents: int(row.Agents),
				External: int(row.External), Backfilled: row.Backfilled,
			})
		}
		return nil
	})
	return counts, err
}
