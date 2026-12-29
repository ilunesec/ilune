package access_test

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Each person's wrong tokens are counted apart, so the right token still works
// for someone else.
func TestWrongBootstrapTokensAreLimited(t *testing.T) {
	service, token := newUnclaimedService(t)
	ctx := context.Background()
	mallory := user(service.Workspace, "mallory")
	for i := range 5 {
		err := service.ClaimBootstrap(ctx, mallory, "wrong")
		if !errors.Is(err, access.ErrInvalidClaim) {
			t.Errorf("claim %d: error = %v, want ErrInvalidClaim", i, err)
		}
	}
	for _, claimed := range []string{"wrong", token} {
		err := service.ClaimBootstrap(ctx, mallory, claimed)
		if !errors.Is(err, access.ErrTooManyClaims) {
			t.Errorf("after five wrong tokens: error = %v, want ErrTooManyClaims", err)
		}
	}
	if err := service.ClaimBootstrap(ctx, user(service.Workspace, "alice"), token); err != nil {
		t.Errorf("another person's claim: %v", err)
	}
	if got := refusedClaims(t, service, mallory); got != 5 {
		t.Errorf("%d refusals in the audit log, want 5", got)
	}
}

// Claims of one person are checked one at a time, so parallel ones cannot all
// get past the limit.
func TestAClaimDuringAnotherIsRefusedAtOnce(t *testing.T) {
	service, token := newUnclaimedService(t)
	ctx := context.Background()
	alice := user(service.Workspace, "alice")
	err := service.Store.InWorkspace(ctx, service.Workspace, func(q *db.Queries) error {
		if locked, err := q.TryLockGuesses(ctx, alice.Actor()); err != nil || !locked {
			t.Fatalf("hold the lock: %v, %v", locked, err)
		}
		err := service.ClaimBootstrap(ctx, alice, token)
		if !errors.Is(err, access.ErrClaimInProgress) {
			t.Errorf("while busy: error = %v, want ErrClaimInProgress", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := refusedClaims(t, service, alice); got != 0 {
		t.Errorf("%d refusals in the audit log, want none", got)
	}
}

func refusedClaims(t *testing.T, service *access.Service, p access.Principal) int64 {
	t.Helper()
	var count int64
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			count, err = q.CountRecentDenials(context.Background(), db.CountRecentDenialsParams{
				Actor: p.Actor(), Actions: []string{"bootstrap.claimed"}, WindowMinutes: 15,
			})
			return err
		})
	if err != nil {
		t.Fatalf("count the refused claims: %v", err)
	}
	return count
}

func newService(t *testing.T) (*access.Service, access.Principal) {
	t.Helper()
	service, token := newUnclaimedService(t)
	alice := user(service.Workspace, "alice")
	if err := service.ClaimBootstrap(context.Background(), alice, token); err != nil {
		t.Fatalf("claim: %v", err)
	}
	alice.Role = access.RoleAdministrator
	return service, alice
}

func newUnclaimedService(t *testing.T) (*access.Service, string) {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run the access tests; CI always sets it")
	}
	ctx := context.Background()
	database, err := store.Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	workspace, err := database.EnsureWorkspace(ctx, "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	service := &access.Service{Store: database, Workspace: workspace}
	token, err := service.IssueBootstrapToken(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return service, token
}

func user(workspace uuid.UUID, name string) access.Principal {
	return access.Principal{
		Workspace: workspace, Kind: access.KindUser, Name: name,
		Issuer: "https://idp.example.test", Subject: name, Scope: access.ScopeRole,
	}
}

func identity(p access.Principal) access.Identity {
	return access.Identity{Issuer: p.Issuer, Subject: p.Subject, Name: p.Name}
}

func administrators(t *testing.T, service *access.Service) int64 {
	t.Helper()
	var count int64
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			count, err = q.CountAdministrators(context.Background())
			return err
		})
	if err != nil {
		t.Fatalf("count administrators: %v", err)
	}
	return count
}

// Without an administrator, only someone with access to the server could
// restore one. bob is still treated as an administrator, like a request that
// passed authorise before his role was removed.
func TestTheLastAdministratorCannotBeRemoved(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	bob := user(service.Workspace, "bob")
	bob.Role = access.RoleAdministrator
	if err := service.SetRole(ctx, alice, identity(bob), access.RoleAdministrator); err != nil {
		t.Fatalf("grant bob: %v", err)
	}
	if err := service.RemoveRole(ctx, alice, identity(bob)); err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	for _, change := range []func() error{
		func() error { return service.RemoveRole(ctx, bob, identity(alice)) },
		func() error { return service.SetRole(ctx, bob, identity(alice), access.RoleOperator) },
	} {
		if err := change(); !errors.Is(err, access.ErrLastAdministrator) {
			t.Errorf("demoting the last administrator: error = %v, want ErrLastAdministrator", err)
		}
	}
	if n := administrators(t, service); n != 1 {
		t.Errorf("administrators = %d, want 1", n)
	}
}

// This stops administrators from locking themselves out.
func TestAdministratorsCannotChangeTheirOwnRole(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	if err := service.RemoveRole(ctx, alice, identity(alice)); !errors.Is(err, access.ErrOwnRole) {
		t.Errorf("RemoveRole on oneself: error = %v, want ErrOwnRole", err)
	}
	err := service.SetRole(ctx, alice, identity(alice), access.RoleViewer)
	if !errors.Is(err, access.ErrOwnRole) {
		t.Errorf("SetRole on oneself: error = %v, want ErrOwnRole", err)
	}
}

func TestConcurrentRemovalsLeaveAnAdministrator(t *testing.T) {
	service, alice := newService(t)
	bob := user(service.Workspace, "bob")
	bob.Role = access.RoleAdministrator
	ctx := context.Background()
	for range 20 {
		if err := service.SetRole(ctx, alice, identity(bob), access.RoleAdministrator); err != nil {
			t.Fatalf("grant bob: %v", err)
		}
		if err := service.SetRole(ctx, bob, identity(alice), access.RoleAdministrator); err != nil {
			t.Fatalf("grant alice: %v", err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, pair := range [][2]access.Principal{{alice, bob}, {bob, alice}} {
			wg.Go(func() {
				<-start
				_ = service.RemoveRole(ctx, pair[0], identity(pair[1]))
			})
		}
		close(start)
		wg.Wait()
		if n := administrators(t, service); n < 1 {
			t.Fatalf("concurrent removals left %d administrators", n)
		}
	}
}
