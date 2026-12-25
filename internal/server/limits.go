package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
)

// bounds returns the context for database work, the largest body allowed and
// whether this is an upload. Uploads can take much longer, so they have no
// database time limit.
func bounds(r *http.Request) (context.Context, int64, bool) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/uploads") {
		return r.Context(), ingest.MaxUploadBytes, true
	}
	return store.WithRequestLimits(r.Context(), databaseLimit), maxBodyBytes, false
}

// extendDeadlines gives an authenticated upload more time than other requests.
// If the deadlines cannot be changed, it is an error, or the upload would be
// cut off after a minute without a response.
func extendDeadlines(w http.ResponseWriter) error {
	deadline := time.Now().Add(ingest.UploadTimeout)
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(deadline); err != nil {
		return fmt.Errorf("extend the upload's read deadline: %w", err)
	}
	if err := controller.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("extend the upload's write deadline: %w", err)
	}
	return nil
}

// afterUpload returns a context for reporting a stored upload. It is not
// cancelled if the caller disconnects, but has the normal database time limit.
func afterUpload(ctx context.Context) context.Context {
	return store.WithRequestLimits(context.WithoutCancel(ctx), databaseLimit)
}

type readDeadlineKey struct{}

// Lets ingestion cut off an upload that stops sending data.
func withReadDeadline(ctx context.Context, w http.ResponseWriter) context.Context {
	return context.WithValue(ctx, readDeadlineKey{}, http.NewResponseController(w).SetReadDeadline)
}

func readDeadlineFrom(ctx context.Context) func(time.Time) error {
	set, _ := ctx.Value(readDeadlineKey{}).(func(time.Time) error)
	return set
}

// overRequestLimit reports whether the database work hit a time limit:
//
//   - no database connection was free in time
//   - a statement ran or waited for a lock too long (57014)
//   - a transaction ran too long (25P04) or was idle too long (25P03)
//
// Waiting for locks is normal during uploads, so the caller is told that Ilune
// is busy.
func overRequestLimit(err error) bool {
	if errors.Is(err, store.ErrNoConnection) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) &&
		(pgErr.Code == "57014" || pgErr.Code == "25P04" || pgErr.Code == "25P03")
}
