package server_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

func openOneConnectionStore(t *testing.T) *store.Store {
	t.Helper()
	raw := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run the API tests; CI always sets it")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		// err is left out because it quotes the URL with the password.
		t.Fatal("ILUNE_TEST_DATABASE_URL is not a valid URL")
	}
	query := parsed.Query()
	query.Set("pool_max_conns", "1")
	parsed.RawQuery = query.Encode()
	ctx := context.Background()
	database, err := store.Open(ctx, parsed.String())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return database
}

// holdConnection uses the pool's only connection until release is closed. It
// then runs a read on it, and done gets the result.
func holdConnection(
	t *testing.T, database *store.Store, workspace uuid.UUID,
) (release chan struct{}, done chan error) {
	t.Helper()
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		ctx := context.Background()
		done <- database.InWorkspace(ctx, workspace, func(q *db.Queries) error {
			close(held)
			<-release
			_, err := q.ListSources(ctx)
			return err
		})
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("hold the only connection: %v", err)
	}
	return release, done
}

// With every database connection in use, a request is told in good time that
// Ilune is busy and when to retry. It is logged once, and the connection in use
// is not affected.
func TestARequestWithNoFreeConnectionIsAnsweredBusy(t *testing.T) {
	t.Parallel()
	database := openOneConnectionStore(t)
	ctx := context.Background()
	workspace, err := database.EnsureWorkspace(ctx, "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	var logs bytes.Buffer
	handler := mustNew(t, server.Config{
		Database: database, Access: &access.Service{
			Store: database, Verifier: users, Workspace: workspace,
		},
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	release, done := holdConnection(t, database, workspace)
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/sources", nil)
	request.Header.Set("Authorization", "Bearer "+aliceToken)
	recorder := httptest.NewRecorder()
	start := time.Now()
	handler.ServeHTTP(recorder, request)
	waited := time.Since(start)
	close(release)
	if err := <-done; err != nil {
		t.Errorf("the transaction holding the connection = %v, want it to finish", err)
	}
	// A statement may run for half of WriteTimeout. The wait for a connection
	// is a quarter of that.
	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Header().Get("Retry-After") != "30" || waited > server.WriteTimeout/8+5*time.Second {
		t.Errorf("a request with no free connection = %d, Retry-After %q after %v; want 503 "+
			"and 30 within %v", recorder.Code, recorder.Header().Get("Retry-After"), waited,
			server.WriteTimeout/8)
	}
	if lines := strings.Count(logs.String(), "\n"); lines != 1 ||
		!strings.Contains(logs.String(), "path=/api/v1/sources") {
		t.Errorf("logged %d lines, want one naming the route:\n%s", lines, logs.String())
	}
}
