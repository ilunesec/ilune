package access_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/store/db"
)

func inWorkspaceSQL(t *testing.T, workspace uuid.UUID, statement string, args ...any) {
	t.Helper()
	ctx := context.Background()
	conn := testConnection(t)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // A no-op after Commit.
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, workspace.String())
	if err == nil {
		_, err = tx.Exec(ctx, statement, args...)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

func tokenHealth(t *testing.T, service *access.Service) access.TokenHealth {
	t.Helper()
	var health access.TokenHealth
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			health, err = service.APITokenHealth(context.Background(), q, time.Now(),
				30*24*time.Hour)
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return health
}

func auditActions(t *testing.T, service *access.Service, action string) int {
	t.Helper()
	count := 0
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for _, event := range events {
				if event.Action == action {
					count++
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return count
}

// An expired token is audited at most every five minutes, so that a pipeline
// that retries cannot flood the log.
func TestExpiringAndExpiredTokensAreReported(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	soon, err := service.CreateAPIToken(ctx, alice,
		access.TokenRequest{Name: "soon", Lifetime: 10 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	createToken(t, service, alice) // an hour: also within the window
	later, err := service.CreateAPIToken(ctx, alice,
		access.TokenRequest{Name: "later", Lifetime: 60 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if health := tokenHealth(t, service); health.Expiring != 2 || health.ExpiredInUse != 0 {
		t.Errorf("health = %+v; want 2 expiring, none expired in use", health)
	}

	inWorkspaceSQL(t, service.Workspace,
		`UPDATE api_tokens SET expires_at = now() - interval '1 day' WHERE id = $1`, soon.ID)
	for range 3 {
		_, err := authenticate(service, soon.Value)
		if !errors.Is(err, access.ErrUnauthenticated) || strings.Contains(err.Error(), "record") {
			t.Fatalf("an expired token: error = %v; want refused and recorded", err)
		}
	}
	if health := tokenHealth(t, service); health.Expiring != 1 || health.ExpiredInUse != 1 {
		t.Errorf("health = %+v; want 1 expiring, 1 expired in use", health)
	}
	if n := auditActions(t, service, "api_token.expired_presented"); n != 1 {
		t.Errorf("expired token audited %d times for 3 uses, want once", n)
	}

	// A forged or revoked token is not recorded.
	if _, err := authenticate(service, later.Value+"x"); !errors.Is(err, access.ErrUnauthenticated) {
		t.Fatalf("a forged token: %v", err)
	}
	if err := service.RevokeAPIToken(ctx, alice, soon.ID); err != nil {
		t.Fatal(err)
	}
	if health := tokenHealth(t, service); health.ExpiredInUse != 0 {
		t.Errorf("health = %+v; want a revoked token not counted", health)
	}
}
