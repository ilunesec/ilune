package access_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

// A caller who disconnects right after being refused must not be able to stop
// it being recorded.
func TestAuditSurvivesACancelledCaller(t *testing.T) {
	service, alice := newService(t)
	bob := user(alice.Workspace, "bob")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	denied := access.Event{
		Action: "access.denied", Target: "SetUserRole", Outcome: access.OutcomeDenied,
	}
	if err := service.Audit(ctx, bob, denied); err != nil {
		t.Fatalf("Audit with a cancelled context: %v", err)
	}
	var found bool
	err := service.Store.InWorkspace(context.Background(), alice.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 50})
			for _, row := range rows {
				found = found || (row.Action == "access.denied" && row.Target == "SetUserRole")
			}
			return err
		})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if !found {
		t.Error("the refusal is not in the audit log")
	}
}

func lastUsed(t *testing.T, service *access.Service, p access.Principal) time.Time {
	t.Helper()
	var at time.Time
	err := service.Store.InWorkspace(context.Background(), p.Workspace, func(q *db.Queries) error {
		rows, err := q.ListAPITokens(context.Background(), db.ListAPITokensParams{})
		if err == nil && len(rows) == 1 && rows[0].LastUsedAt.Valid {
			at = rows[0].LastUsedAt.Time
		}
		return err
	})
	if err != nil {
		t.Fatalf("list tokens: %v", err)
	}
	return at
}

// Without this, every request would write to the token's row.
func TestTokenUseIsRecordedAtMostEveryFewMinutes(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	token, err := service.CreateAPIToken(ctx, alice, access.TokenRequest{
		Name: "automation", Lifetime: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if _, err := service.Authenticate(ctx, "Bearer "+token.Value); err != nil {
		t.Fatalf("first use: %v", err)
	}
	first := lastUsed(t, service, alice)
	if first.IsZero() {
		t.Fatal("the first use was not recorded")
	}
	if _, err := service.Authenticate(ctx, "Bearer "+token.Value); err != nil {
		t.Fatalf("second use: %v", err)
	}
	if again := lastUsed(t, service, alice); !again.Equal(first) {
		t.Errorf("last use moved from %s to %s within the interval", first, again)
	}
	// After the interval, the next use is recorded again.
	backdateTokenUse(t, alice, 10*time.Minute)
	stale := lastUsed(t, service, alice)
	if _, err := service.Authenticate(ctx, "Bearer "+token.Value); err != nil {
		t.Fatalf("use after the interval: %v", err)
	}
	if after := lastUsed(t, service, alice); !after.After(stale) {
		t.Errorf("last use stayed at %s after the interval, want it moved on", after)
	}
}

func backdateTokenUse(t *testing.T, p access.Principal, by time.Duration) {
	t.Helper()
	ctx := context.Background()
	conn := testConnection(t)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("backdate token use: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // A no-op after Commit.
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, p.Workspace.String())
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE api_tokens SET last_used_at = now() - make_interval(secs => $1)`,
			by.Seconds())
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatalf("backdate token use: %v", err)
	}
}

// testConnection connects to the test database and closes the connection after
// the test.
func testConnection(t *testing.T) *pgx.Conn {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(ctx); err != nil {
			t.Errorf("close the test connection: %v", err)
		}
	})
	return conn
}

func TestConcurrentBootstrapClaimsMakeOneAdministrator(t *testing.T) {
	service, token := newUnclaimedService(t)
	const claimants = 8
	// While the token's row is locked, every claimant passes the "no
	// administrator" check and waits. This makes them all race when the lock is
	// released.
	release := lockBootstrapToken(t, service)
	results := make(chan error, claimants)
	for n := range claimants {
		go func() {
			results <- service.ClaimBootstrap(context.Background(),
				user(service.Workspace, fmt.Sprintf("user-%d", n)), token)
		}()
	}
	time.Sleep(500 * time.Millisecond)
	release()
	won, refused := 0, 0
	for range claimants {
		switch err := <-results; {
		case err == nil:
			won++
		case errors.Is(err, access.ErrInvalidClaim):
			refused++
		default:
			t.Errorf("claim failed: %v", err)
		}
	}
	if won != 1 || refused != claimants-1 {
		t.Errorf("%d claims won and %d were refused, want 1 and %d", won, refused, claimants-1)
	}
	var admins, denials int
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			count, err := q.CountAdministrators(context.Background())
			if err != nil {
				return err
			}
			admins = int(count)
			events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 50})
			for _, event := range events {
				if event.Action == "bootstrap.claimed" && event.Outcome == "denied" {
					denials++
				}
			}
			return err
		})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if admins != 1 || denials != claimants-1 {
		t.Errorf("%d administrators and %d audited refusals, want 1 and %d",
			admins, denials, claimants-1)
	}
}

func lockBootstrapToken(t *testing.T, service *access.Service) func() {
	t.Helper()
	ctx := context.Background()
	conn := testConnection(t)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("lock the bootstrap token: %v", err)
	}
	workspace := service.Workspace.String()
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, workspace)
	if err == nil {
		_, err = tx.Exec(ctx, `SELECT 1 FROM bootstrap_tokens FOR UPDATE`)
	}
	if err != nil {
		t.Fatalf("lock the bootstrap token: %v", err)
	}
	return func() {
		if err := tx.Rollback(ctx); err != nil {
			t.Errorf("release the bootstrap token: %v", err)
		}
	}
}

// The only database connection is taken, so the audit write cannot run.
func TestAuditGivesUpWhenTheDatabaseCannotServeIt(t *testing.T) {
	_, alice := newService(t)
	ctx := context.Background()
	dsn, err := url.Parse(os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("parse the test database URL: %v", err)
	}
	query := dsn.Query()
	query.Set("pool_max_conns", "1")
	dsn.RawQuery = query.Encode()
	single, err := store.Open(ctx, dsn.String())
	if err != nil {
		t.Fatalf("open a one-source store: %v", err)
	}
	t.Cleanup(single.Close)
	service := &access.Service{Store: single, Workspace: alice.Workspace}
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = single.InWorkspace(ctx, alice.Workspace, func(*db.Queries) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	defer close(release)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	done := make(chan error, 1)
	go func() {
		done <- service.Audit(cancelled, alice, access.Event{
			Action: "access.denied", Target: "x", Outcome: access.OutcomeDenied,
		})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Audit reported success without a database connection")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Audit still waiting after 30s; it has no deadline")
	}
}
