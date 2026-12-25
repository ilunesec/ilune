package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
)

// Only uploads have no database time limit, because a whole scan can take long
// to store.
func TestOnlyUploadsRunWithoutTheRequestLimit(t *testing.T) {
	cases := []struct {
		method, path string
		upload       bool
	}{
		{http.MethodGet, apiBase + "/identities", false},
		{http.MethodPost, apiBase + "/tokens", false},
		{http.MethodPost, apiBase + "/sources/1/uploads", true},
		{http.MethodGet, apiBase + "/sources/1/uploads", false},
	}
	for _, c := range cases {
		request := httptest.NewRequestWithContext(context.Background(), c.method, c.path, nil)
		ctx, body, upload := bounds(request)
		limit, limited := store.RequestLimit(ctx)
		wantBody := int64(maxBodyBytes)
		if c.upload {
			wantBody = ingest.MaxUploadBytes
		}
		if upload != c.upload || limited == c.upload || body != wantBody ||
			(limited && limit >= WriteTimeout) {
			t.Errorf("%s %s: upload %v, limited %v (%v), body %d; want upload %v", c.method,
				c.path, upload, limited, limit, body, c.upload)
		}
	}
}

// A request that hits the database time limit, often while waiting for a lock,
// is told to try again. Other database errors are internal errors.
func TestARequestOverItsLimitIsAnsweredBusy(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"statement timeout":   {fmt.Errorf("evaluate: %w", &pgconn.PgError{Code: "57014"}), true},
		"idle in transaction": {&pgconn.PgError{Code: "25P03"}, true},
		"transaction timeout": {&pgconn.PgError{Code: "25P04"}, true},
		"no free connection":  {fmt.Errorf("begin: %w", store.ErrNoConnection), true},
		"unique violation":    {&pgconn.PgError{Code: "23505"}, false},
		"other":               {errors.New("boom"), false},
	}
	for name, c := range cases {
		if got := overRequestLimit(c.err); got != c.want {
			t.Errorf("%s: overRequestLimit = %v, want %v", name, got, c.want)
		}
	}
}

// busyDatabase finds no free connection for the health page's read.
type busyDatabase struct{}

func (busyDatabase) Ping(context.Context) error { return nil }

func (busyDatabase) Health(context.Context) (store.DatabaseHealth, error) {
	return store.DatabaseHealth{}, fmt.Errorf("read database health: %w", store.ErrNoConnection)
}

// With no free database connection, the request is answered as busy. The
// database is not reported as unreachable.
func TestAFullPoolIsNotShownAsAnUnreachableDatabase(t *testing.T) {
	h := &handlers{
		database: busyDatabase{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	response, err := h.GetHealth(context.Background(), apiserver.GetHealthRequestObject{})
	if !overRequestLimit(err) || response != nil {
		t.Errorf("health with no free connection = %v, %v; want no answer and busy", response,
			err)
	}
}

// An upload that finds no free upload slot gets 503 with a time to retry, and
// nothing is stored.
func TestABusyUploadIsAnswered503(t *testing.T) {
	h := &handlers{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		apiBase+"/sources/1/uploads", nil)
	h.writeError(recorder, request, fmt.Errorf("upload: %w", ingest.ErrBusy))
	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Header().Get("Retry-After") != "30" {
		t.Errorf("a busy upload = %d, Retry-After %q; want 503 and 30", recorder.Code,
			recorder.Header().Get("Retry-After"))
	}
}

// A connection that cannot take an upload's longer deadlines is an error, not
// an upload cut off after a minute.
func TestUnchangeableDeadlinesAreAnError(t *testing.T) {
	if err := extendDeadlines(httptest.NewRecorder()); err == nil {
		t.Error("extendDeadlines on a writer without a connection succeeded")
	}
}
