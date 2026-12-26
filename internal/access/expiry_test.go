package access_test

import (
	"context"
	"errors"
	"fmt"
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

	// A forged token is not recorded.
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

// A revoked token may have leaked, so an administrator needs to see that
// someone still presents it. It is audited like an expired one, at most every
// five minutes, and a token that is also expired is reported only as revoked.
func TestARevokedTokenIsReported(t *testing.T) {
	for name, expired := range map[string]bool{"revoked": false, "revoked and expired": true} {
		t.Run(name, func(t *testing.T) {
			service, alice := newService(t)
			value := createToken(t, service, alice)
			token, err := authenticate(service, value)
			if err != nil {
				t.Fatal(err)
			}
			err = service.RevokeAPIToken(context.Background(), alice, token.TokenID)
			if err != nil {
				t.Fatal(err)
			}
			if expired {
				inWorkspaceSQL(t, service.Workspace,
					`UPDATE api_tokens SET expires_at = now() - interval '1 day' WHERE id = $1`,
					token.TokenID)
			}
			present(t, service, value, 3)
			if n := auditActions(t, service, "api_token.revoked_presented"); n != 1 {
				t.Fatalf("revoked token audited %d times for 3 uses, want once", n)
			}
			assertNamesToken(t, service, "api_token.revoked_presented", token, value)

			// A token that never existed adds no entry, though it names the workspace.
			present(t, service, value+"x", 1)
			if n := auditActions(t, service, "api_token.revoked_presented"); n != 1 {
				t.Errorf("an unknown token was audited: %d entries, want 1", n)
			}

			inWorkspaceSQL(t, service.Workspace,
				`UPDATE api_tokens SET expired_presented_at = now() - interval '6 minutes'
				 WHERE id = $1`, token.TokenID)
			present(t, service, value, 1)
			if n := auditActions(t, service, "api_token.revoked_presented"); n != 2 {
				t.Errorf("revoked token audited %d times after five minutes, want 2", n)
			}
			if n := auditActions(t, service, "api_token.expired_presented"); n != 0 {
				t.Errorf("a revoked token was also audited as expired %d times", n)
			}
			if health := tokenHealth(t, service); health.ExpiredInUse != 0 {
				t.Errorf("health = %+v; want a revoked token not counted", health)
			}
		})
	}
}

// present authenticates with a token that must be refused, without saying why.
func present(t *testing.T, service *access.Service, value string, times int) {
	t.Helper()
	for range times {
		_, err := authenticate(service, value)
		if err == nil || err.Error() != access.ErrUnauthenticated.Error() {
			t.Fatalf("a refused token: error = %v; want only %v", err, access.ErrUnauthenticated)
		}
	}
}

// assertNamesToken checks that the action's entries name the token and do not
// hold its value.
func assertNamesToken(
	t *testing.T, service *access.Service, action string, token access.Principal, value string,
) {
	t.Helper()
	secret := value[len(value)-20:]
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for _, e := range events {
				if e.Action != action {
					continue
				}
				if e.Target != token.TokenID.String() || e.Actor != token.Actor() ||
					e.Outcome != access.OutcomeDenied ||
					!strings.Contains(string(e.Detail), token.Name) {
					t.Errorf("entry = %+v %s; want it to deny and name the token", e, e.Detail)
				}
				if strings.Contains(fmt.Sprintf("%s %s %s", e.Actor, e.Target, e.Detail), secret) {
					t.Error("the entry holds the token's value")
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
}
