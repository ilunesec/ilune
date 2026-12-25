package access_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

func localPerson(t *testing.T) (*access.Service, access.Principal, *fakeAccounts, string) {
	t.Helper()
	service, alice, accounts := withAccounts(t)
	carol, password, err := service.CreateLocalAccount(context.Background(), alice,
		"carol@example.test", "carol", access.RoleViewer)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return service, access.Principal{
		Workspace: service.Workspace, Kind: access.KindUser, Name: "carol",
		Issuer: carol.Issuer, Subject: carol.Subject, Role: access.RoleViewer,
		Scope: access.ScopeRole,
	}, accounts, password
}

func TestRenamingOneself(t *testing.T) {
	service, carol, _, _ := localPerson(t)
	ctx := context.Background()
	if name, err := service.RenameSelf(ctx, carol, "  Carol Jones "); err != nil ||
		name != "Carol Jones" {
		t.Fatalf("rename = %q, %v; want Carol Jones", name, err)
	}
	row, _ := userRow(t, service, access.Identity{Issuer: carol.Issuer, Subject: carol.Subject})
	if row.Name != "Carol Jones" {
		t.Errorf("name = %q in Ilune, want Carol Jones", row.Name)
	}
	for _, name := range []string{"", "   ", "a\nb", strings.Repeat("é", 51)} {
		if _, err := service.RenameSelf(ctx, carol, name); !errors.Is(err, access.ErrBadName) {
			t.Errorf("name %q: error = %v, want ErrBadName", name, err)
		}
	}
	if !audited(t, service, carol, "user.renamed", carol.Issuer+"#"+carol.Subject) {
		t.Error("the rename is not audited")
	}
}

func TestSelfServiceIsForLocalAccounts(t *testing.T) {
	service, alice, _ := withAccounts(t)
	ctx := context.Background()
	token := alice
	token.Kind = access.KindAPIToken
	for name, tt := range map[string]struct {
		caller access.Principal
		want   error
	}{
		"another provider": {alice, access.ErrNotLocalAccount},
		"an API token":     {token, access.ErrForbidden},
	} {
		calls := map[string]error{
			"rename":   renameErr(service, tt.caller),
			"password": service.ChangeOwnPassword(ctx, tt.caller, "a", strings.Repeat("b", 15)),
			"mfa":      service.ResetOwnMFA(ctx, tt.caller, "a"),
		}
		for call, err := range calls {
			if !errors.Is(err, tt.want) {
				t.Errorf("%s, %s: error = %v, want %v", name, call, err, tt.want)
			}
		}
	}
}

func TestChangingOnesPassword(t *testing.T) {
	service, carol, accounts, password := localPerson(t)
	ctx := context.Background()
	for name, next := range map[string]string{
		"14 characters":                    strings.Repeat("a", 14),
		"73 bytes":                         strings.Repeat("a", 73),
		"37 two-byte characters, 74 bytes": strings.Repeat("é", 37),
	} {
		if err := service.ChangeOwnPassword(ctx, carol, password, next); !errors.Is(err,
			access.ErrWeakPassword) {
			t.Errorf("%s: error = %v, want ErrWeakPassword", name, err)
		}
	}
	chosen := strings.Repeat("é", 15)
	err := service.ChangeOwnPassword(ctx, carol, "not it", chosen)
	if !errors.Is(err, access.ErrWrongPassword) || accounts.accounts["user-1"] != password {
		t.Errorf("wrong current password: error = %v, password changed %v", err,
			accounts.accounts["user-1"] != password)
	}
	if !deniedInAudit(t, service, carol, "user.password_changed") {
		t.Error("the wrong current password is not audited as denied")
	}
	if err := service.ChangeOwnPassword(ctx, carol, password, chosen); err != nil ||
		accounts.accounts["user-1"] != chosen {
		t.Errorf("change: error = %v; want the chosen password set", err)
	}
	if !audited(t, service, carol, "user.password_changed", carol.Issuer+"#"+carol.Subject) {
		t.Error("the change is not audited")
	}
}

func TestResettingOnesOwnOneTimeCode(t *testing.T) {
	service, carol, accounts, password := localPerson(t)
	ctx := context.Background()
	if err := service.ResetOwnMFA(ctx, carol, "not it"); !errors.Is(err, access.ErrWrongPassword) ||
		len(accounts.resets) != 0 {
		t.Errorf("wrong password: error = %v, resets %v", err, accounts.resets)
	}
	if err := service.ResetOwnMFA(ctx, carol, password); err != nil ||
		len(accounts.resets) != 1 || accounts.resets[0] != "user-1" {
		t.Errorf("reset: error = %v, resets %v", err, accounts.resets)
	}
}

func deniedInAudit(t *testing.T, service *access.Service, p access.Principal, action string) bool {
	t.Helper()
	found := false
	err := service.Store.InWorkspace(context.Background(), p.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for _, row := range rows {
				found = found || (row.Action == action && row.Outcome == string(access.OutcomeDenied))
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func renameErr(service *access.Service, p access.Principal) error {
	_, err := service.RenameSelf(context.Background(), p, "x")
	return err
}

// The ID token keeps the old name until it is refreshed.
func TestARenameSurvivesTheNextSignIn(t *testing.T) {
	service, carol, _, _ := localPerson(t)
	if _, err := service.RenameSelf(context.Background(), carol, "Carol Jones"); err != nil {
		t.Fatal(err)
	}
	identity := access.Identity{Issuer: carol.Issuer, Subject: carol.Subject, Name: "carol"}
	service.Verifier = fixedVerifier{raw: "carol-id-token", identity: identity}
	signedIn, err := authenticate(service, "carol-id-token")
	if err != nil || signedIn.Name != "Carol Jones" {
		t.Errorf("signed in as %q, %v; want the chosen name", signedIn.Name, err)
	}
	row, _ := userRow(t, service, identity)
	if row.Name != "Carol Jones" {
		t.Errorf("stored name = %q after sign-in, want Carol Jones", row.Name)
	}
}

// An empty password counts as a wrong one.
func TestWrongPasswordsAreLimited(t *testing.T) {
	service, carol, accounts, password := localPerson(t)
	ctx := context.Background()
	for i, guess := range []string{"", "a", "b", "c", "d"} {
		if err := service.ResetOwnMFA(ctx, carol, guess); !errors.Is(err, access.ErrWrongPassword) {
			t.Errorf("guess %d: error = %v, want ErrWrongPassword", i, err)
		}
	}
	err := service.ChangeOwnPassword(ctx, carol, password, strings.Repeat("n", 15))
	if !errors.Is(err, access.ErrTooManyAttempts) || accounts.accounts["user-1"] != password {
		t.Errorf("after five wrong guesses: error = %v, password changed %v", err,
			accounts.accounts["user-1"] != password)
	}
}

// A refused check does not count as a wrong password.
func TestABusyCheckIsRefusedAtOnce(t *testing.T) {
	service, carol, _, password := localPerson(t)
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			if locked, err := q.TryLockPasswordCheck(context.Background(), carol.Actor()); err != nil ||
				!locked {
				t.Fatalf("hold the lock: %v, %v", locked, err)
			}
			err := service.ResetOwnMFA(context.Background(), carol, password)
			if !errors.Is(err, access.ErrCheckInProgress) {
				t.Errorf("while busy: error = %v, want ErrCheckInProgress", err)
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if deniedInAudit(t, service, carol, "user.own_mfa_reset") {
		t.Error("a busy check was recorded as a wrong password")
	}
}

// Their ID token stays valid until it expires.
func TestADisabledPersonCannotChangeTheirAccount(t *testing.T) {
	service, alice, _ := withAccounts(t)
	ctx := context.Background()
	identity, password, err := service.CreateLocalAccount(ctx, alice, "carol@example.test",
		"carol", access.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DisableLocalAccount(ctx, alice, identity); err != nil {
		t.Fatal(err)
	}
	carol := access.Principal{
		Workspace: service.Workspace, Kind: access.KindUser, Issuer: identity.Issuer,
		Subject: identity.Subject, Scope: access.ScopeRole,
	}
	if _, err := service.RenameSelf(ctx, carol, "Mallory"); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("rename: error = %v, want forbidden", err)
	}
	if err := service.ResetOwnMFA(ctx, carol, password); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("mfa reset: error = %v, want forbidden", err)
	}
}

// No more than five guesses are checked, even when they arrive at once.
func TestParallelGuessesAreLimited(t *testing.T) {
	service, carol, _, _ := localPerson(t)
	var wg sync.WaitGroup
	results := make(chan error, 12)
	for i := range 12 {
		wg.Go(func() {
			results <- service.ResetOwnMFA(context.Background(), carol, strings.Repeat("x", i+1))
		})
	}
	wg.Wait()
	close(results)
	wrong := 0
	for err := range results {
		if errors.Is(err, access.ErrWrongPassword) {
			wrong++
		} else if !errors.Is(err, access.ErrTooManyAttempts) &&
			!errors.Is(err, access.ErrCheckInProgress) && !errors.Is(err, access.ErrAccountsBusy) {
			t.Errorf("error = %v, want wrong or too many", err)
		}
	}
	if wrong < 1 || wrong > 5 {
		t.Errorf("%d guesses were checked, want 1 to 5", wrong)
	}
}

// Such as an account in Dex's own configuration file.
func TestAnUnrecordedLocalAccountTakesTheTokensName(t *testing.T) {
	service, _, _ := withAccounts(t)
	admin := access.Identity{
		Issuer: dexIssuer, Subject: dexadmin.Subject("static-admin"), Name: "admin",
	}
	service.Verifier = fixedVerifier{raw: "carol-id-token", identity: admin}
	signedIn, err := authenticate(service, "carol-id-token")
	if err != nil || signedIn.Name != "admin" {
		t.Errorf("signed in as %q, %v; want the token's name", signedIn.Name, err)
	}
}

// The caller must be told that the old sessions are still open.
func TestAChangeWithSessionsKeptIsRecorded(t *testing.T) {
	service, carol, accounts, password := localPerson(t)
	accounts.setErr = dexadmin.ErrPasswordSessionsKept
	err := service.ChangeOwnPassword(context.Background(), carol, password, strings.Repeat("n", 15))
	if !errors.Is(err, dexadmin.ErrPasswordSessionsKept) {
		t.Errorf("error = %v, want ErrPasswordSessionsKept", err)
	}
	if !audited(t, service, carol, "user.password_changed", carol.Issuer+"#"+carol.Subject) {
		t.Error("the change is not audited")
	}
}

func TestPasswordChecksAreBounded(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	ctx := context.Background()
	people := make([]access.Principal, 3)
	for i := range people {
		identity, _, err := service.CreateLocalAccount(ctx, alice,
			fmt.Sprintf("p%d@example.test", i), fmt.Sprintf("p%d", i), access.RoleViewer)
		if err != nil {
			t.Fatal(err)
		}
		people[i] = access.Principal{
			Workspace: service.Workspace, Kind: access.KindUser, Issuer: identity.Issuer,
			Subject: identity.Subject, Scope: access.ScopeRole,
		}
	}
	// Much longer than a slow test runner needs.
	const wait = 10 * time.Second
	gate := make(chan struct{})
	accounts.verifyGate, accounts.verifyArrived = gate, make(chan struct{}, len(people))
	var wg sync.WaitGroup
	release := sync.OnceFunc(func() { close(gate); wg.Wait() })
	t.Cleanup(release)
	for _, p := range people[:2] {
		wg.Go(func() { _ = service.ResetOwnMFA(ctx, p, "wrong") })
	}
	for range 2 {
		select {
		case <-accounts.verifyArrived:
		case <-time.After(wait):
			t.Fatal("a held check never reached Dex")
		}
	}
	// Without the limit, the third check would wait at the gate. The deadline
	// makes the test fail instead of hanging.
	third := make(chan error, 1)
	wg.Go(func() { third <- service.ResetOwnMFA(ctx, people[2], "wrong") })
	select {
	case err := <-third:
		if !errors.Is(err, access.ErrAccountsBusy) {
			t.Errorf("a third check while two wait on Dex: error = %v, want ErrAccountsBusy", err)
		}
	case <-time.After(wait):
		t.Fatal("a third check while two wait on Dex was not refused at once")
	}
	release()
}
