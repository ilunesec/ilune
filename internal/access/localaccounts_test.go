package access_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

const dexIssuer = "https://dex.example.test"

type fakeAccounts struct {
	next                     int
	accounts                 map[string]string // user ID to password; "" when locked
	deleted                  []string
	resets                   []string
	locks                    []string // user IDs Lock was asked to lock, in order
	afterReset, beforeDelete func()
	// afterSet runs after Dex has a password that the owner chose.
	afterSet func()
	// deleteErr is returned by Delete after the caller has disconnected.
	deleteErr error
	// setErr is returned after a password change is applied, and lockErr by
	// Lock.
	setErr, lockErr error
	// afterMFAReset runs after Dex gets a one-time code reset. Dex then returns
	// mfaErr.
	afterMFAReset func()
	mfaErr        error
	// If verifyGate is set, each password check waits until it is closed or the
	// context ends, like a slow Dex. It signals verifyArrived first.
	verifyGate    chan struct{}
	verifyArrived chan struct{}
	mu            sync.Mutex
}

func (f *fakeAccounts) VerifyPassword(ctx context.Context, userID, password string) (bool, error) {
	// Like Dex, an empty password is an error, not a wrong password.
	if password == "" {
		return false, errors.New("no password to verify supplied")
	}
	if f.verifyGate != nil {
		// The channel is buffered, so this does not block.
		f.verifyArrived <- struct{}{}
		select {
		case <-f.verifyGate:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	stored, ok := f.accounts[userID]
	if !ok {
		return false, dexadmin.ErrNotFound
	}
	return stored != "" && stored == password, nil
}

func (f *fakeAccounts) SetPassword(_ context.Context, userID, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.accounts[userID]; !ok {
		return dexadmin.ErrNotFound
	}
	f.accounts[userID] = password
	if f.afterSet != nil {
		f.afterSet()
	}
	return f.setErr
}

func (f *fakeAccounts) Create(_ context.Context, _, _ string) (string, string, error) {
	f.next++
	userID := fmt.Sprintf("user-%d", f.next)
	f.accounts[userID] = "password-" + userID
	return userID, f.accounts[userID], nil
}

func (f *fakeAccounts) ResetPassword(ctx context.Context, userID string) (string, error) {
	if _, ok := f.accounts[userID]; !ok {
		return "", dexadmin.ErrNotFound
	}
	f.accounts[userID] = "reset-" + userID
	if f.afterReset != nil {
		f.afterReset()
	}
	// Like gRPC, a cancelled call may still have been applied.
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return f.accounts[userID], nil
}

func (f *fakeAccounts) Lock(ctx context.Context, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.locks = append(f.locks, userID)
	if f.lockErr != nil {
		return f.lockErr
	}
	if _, ok := f.accounts[userID]; !ok {
		return dexadmin.ErrNotFound
	}
	f.accounts[userID] = ""
	return nil
}

func (f *fakeAccounts) ResetMFA(ctx context.Context, userID string) error {
	f.resets = append(f.resets, userID)
	if f.afterMFAReset != nil {
		f.afterMFAReset()
	}
	if f.mfaErr != nil {
		return f.mfaErr
	}
	// Like gRPC, a cancelled call may still have been applied.
	return ctx.Err()
}

func (f *fakeAccounts) Delete(ctx context.Context, userID string) error {
	if f.beforeDelete != nil {
		f.beforeDelete()
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(f.accounts, userID)
	f.deleted = append(f.deleted, userID)
	return nil
}

func withAccounts(t *testing.T) (*access.Service, access.Principal, *fakeAccounts) {
	t.Helper()
	service, alice := newService(t)
	accounts := &fakeAccounts{accounts: map[string]string{}}
	service.Accounts, service.AccountsIssuer = accounts, dexIssuer
	return service, alice, accounts
}

func userRow(
	t *testing.T, service *access.Service, identity access.Identity,
) (db.ListUsersRow, bool) {
	t.Helper()
	var rows []db.ListUsersRow
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			rows, err = q.ListUsers(context.Background(), 100)
			return err
		})
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	for _, row := range rows {
		if row.Issuer == identity.Issuer && row.Subject == identity.Subject {
			return row, true
		}
	}
	return db.ListUsersRow{}, false
}

// Ilune records the Dex subject, so a role can be granted before the first
// sign-in.
func TestCreatingALocalAccountGrantsItsRole(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol, password, err := service.CreateLocalAccount(context.Background(), alice,
		"carol@example.test", "carol", access.RoleOperator)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if carol.Issuer != dexIssuer || carol.Subject != dexadmin.Subject("user-1") ||
		password != accounts.accounts["user-1"] {
		t.Errorf("created %+v with password %q", carol, password)
	}
	row, ok := userRow(t, service, carol)
	if !ok || row.Role.String != string(access.RoleOperator) || row.Name != "carol" {
		t.Errorf("listed as %+v, %v; want carol, operator", row, ok)
	}
	if !service.IsLocalAccount(carol) || service.IsLocalAccount(identity(alice)) {
		t.Error("IsLocalAccount does not tell local accounts from other people")
	}
}

// Otherwise there would be an account that nobody can see.
func TestAnUnrecordedLocalAccountIsDeleted(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	service.AccountsIssuer = "" // users.issuer must not be empty
	_, _, err := service.CreateLocalAccount(context.Background(), alice,
		"carol@example.test", "carol", access.RoleNone)
	if err == nil || len(accounts.accounts) != 0 || len(accounts.deleted) != 1 {
		t.Errorf("error %v; accounts left %v; want the account deleted", err, accounts.accounts)
	}
}

func TestLocalAccountsNeedConfigurationAndALocalPerson(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	bob := identity(user(service.Workspace, "bob"))
	if _, _, err := service.CreateLocalAccount(ctx, alice, "c@example.test", "c",
		access.RoleNone); !errors.Is(err, access.ErrLocalAccountsOff) {
		t.Errorf("create without Dex: error = %v, want ErrLocalAccountsOff", err)
	}
	service.Accounts, service.AccountsIssuer = &fakeAccounts{}, dexIssuer
	for name, call := range map[string]func() error{
		"reset":   func() error { _, err := service.ResetLocalPassword(ctx, alice, bob); return err },
		"mfa":     func() error { return service.ResetLocalMFA(ctx, alice, bob) },
		"disable": func() error { return service.DisableLocalAccount(ctx, alice, bob) },
	} {
		if err := call(); !errors.Is(err, access.ErrNotLocalAccount) {
			t.Errorf("%s for someone from another provider: error = %v, want "+
				"ErrNotLocalAccount", name, err)
		}
	}
}

func TestDisablingALocalAccount(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	ctx := context.Background()
	carol, _, err := service.CreateLocalAccount(ctx, alice, "carol@example.test", "carol",
		access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	asCarol := access.Principal{
		Workspace: service.Workspace, Kind: access.KindUser,
		Issuer: carol.Issuer, Subject: carol.Subject, Role: access.RoleOperator,
	}
	token := createToken(t, service, asCarol)

	if err := service.DisableLocalAccount(ctx, alice, carol); err != nil {
		t.Fatalf("disable: %v", err)
	}
	row, _ := userRow(t, service, carol)
	if row.Role.Valid || !row.DisabledAt.Valid || accounts.accounts["user-1"] != "" {
		t.Errorf("after disabling: role %v, disabled %v, password %q", row.Role,
			row.DisabledAt.Valid, accounts.accounts["user-1"])
	}
	if _, err := authenticate(service, token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("carol's token after disabling: error = %v, want refused", err)
	}

	password, err := service.ResetLocalPassword(ctx, alice, carol)
	row, _ = userRow(t, service, carol)
	if err != nil || password == "" || row.DisabledAt.Valid {
		t.Errorf("reset = %q, %v; disabled %v; want enabled with a new password", password,
			err, row.DisabledAt.Valid)
	}
	if err := service.ResetLocalMFA(ctx, alice, carol); err != nil || accounts.resets[0] != "user-1" {
		t.Errorf("MFA reset = %v, %v", err, accounts.resets)
	}
}

// The error for a half-done disable tells you to disable again, so that has to
// work.
func TestDisablingAgainLocksAgain(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	ctx := context.Background()
	carol, _, err := service.CreateLocalAccount(ctx, alice, "carol@example.test", "carol",
		access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	accounts.lockErr = fmt.Errorf("%w: down", dexadmin.ErrLockSessionsKept)
	if err := service.DisableLocalAccount(ctx, alice, carol); !errors.Is(err,
		dexadmin.ErrLockSessionsKept) {
		t.Fatalf("first disable: error = %v, want ErrLockSessionsKept", err)
	}
	accounts.lockErr = nil
	if err := service.DisableLocalAccount(ctx, alice, carol); err != nil {
		t.Errorf("disable again: %v", err)
	}
	if len(accounts.locks) != 2 || accounts.locks[0] != accounts.locks[1] {
		t.Fatalf("Lock calls %v; want carol's account locked twice", accounts.locks)
	}
	if password := accounts.accounts[accounts.locks[1]]; password != "" {
		t.Errorf("after disabling again, the password is %q; want it locked", password)
	}
}

// Ilune still disables the account, and the audit log shows what Dex kept.
func TestAHalfDoneDisableIsAudited(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	ctx := context.Background()
	for i, test := range []struct {
		lockErr                       error
		passwordLocked, sessionsEnded bool
	}{
		{fmt.Errorf("%w: down", dexadmin.ErrLockSessionsKept), true, false},
		{fmt.Errorf("%w: refused", dexadmin.ErrLockPasswordKept), false, true},
		{errors.New("both failed"), false, false},
	} {
		person, _, err := service.CreateLocalAccount(ctx, alice,
			fmt.Sprintf("p%d@example.test", i), fmt.Sprintf("p%d", i), access.RoleViewer)
		if err != nil {
			t.Fatal(err)
		}
		accounts.lockErr = test.lockErr
		err = service.DisableLocalAccount(ctx, alice, person)
		if !errors.Is(err, test.lockErr) {
			t.Errorf("disable with %q: error = %v, want Lock's", test.lockErr, err)
		}
		if row, found := userRow(t, service, person); !found || !row.DisabledAt.Valid {
			t.Errorf("disable with %q: the person is not disabled in Ilune", test.lockErr)
		}
		want := map[string]any{
			"password_locked": test.passwordLocked, "sessions_ended": test.sessionsEnded,
		}
		if got := lockAudit(t, service, person); !maps.Equal(got, want) {
			t.Errorf("disable with %q: audited %v, want %v", test.lockErr, got, want)
		}
	}
	accounts.lockErr = nil
	person, _, err := service.CreateLocalAccount(ctx, alice, "ok@example.test", "ok",
		access.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DisableLocalAccount(ctx, alice, person); err != nil {
		t.Fatal(err)
	}
	if got := lockAudit(t, service, person); got != nil {
		t.Errorf("a full disable audited a failed lock: %v", got)
	}
}

func lockAudit(t *testing.T, service *access.Service, who access.Identity) map[string]any {
	t.Helper()
	var detail map[string]any
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for _, row := range rows {
				if row.Action == "user.locked" && row.Outcome == access.OutcomeFailed &&
					row.Target == who.Issuer+"#"+who.Subject {
					detail = map[string]any{}
					if err := json.Unmarshal(row.Detail, &detail); err != nil {
						return err
					}
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return detail
}

func TestPasswordResetIsRecordedAfterTheCallerLeaves(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol, _, err := service.CreateLocalAccount(context.Background(), alice, "carol@example.test",
		"carol", access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DisableLocalAccount(context.Background(), alice, carol); err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(context.Background())
	accounts.afterReset = leave
	if _, err := service.ResetLocalPassword(ctx, alice, carol); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if got := auditActions(t, service, "user.password_reset"); got != 1 {
		t.Errorf("%d password_reset events, want 1", got)
	}
	if row, found := userRow(t, service, carol); !found || row.DisabledAt.Valid {
		t.Errorf("carol found %v, disabled %v; want found and enabled", found, row.DisabledAt.Valid)
	}
}

func TestDeleteRemovesTheAccountAfterTheCallerLeaves(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol, _, err := service.CreateLocalAccount(context.Background(), alice, "carol@example.test",
		"carol", access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(context.Background())
	accounts.beforeDelete = leave
	if err := service.DeleteUser(ctx, alice, carol); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(accounts.deleted) != 1 {
		t.Errorf("deleted Dex accounts = %v, want carol's", accounts.deleted)
	}
}

func TestPasswordResetOfACallerWhoLeftDoesNothing(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol, _, err := service.CreateLocalAccount(context.Background(), alice, "carol@example.test",
		"carol", access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(context.Background())
	leave()
	if _, err := service.ResetLocalPassword(ctx, alice, carol); !errors.Is(err, context.Canceled) {
		t.Errorf("reset: error = %v, want context.Canceled", err)
	}
	if accounts.accounts["user-1"] != "password-user-1" {
		t.Errorf("Dex password = %q, want it unchanged", accounts.accounts["user-1"])
	}
	if got := auditActions(t, service, "user.password_reset"); got != 0 {
		t.Errorf("%d password_reset events, want none", got)
	}
}

// A password that Ilune could not record is not returned.
func TestUnrecordedPasswordResetIsReported(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol, _, err := service.CreateLocalAccount(context.Background(), alice, "carol@example.test",
		"carol", access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	accounts.afterReset = service.Store.Close
	password, err := service.ResetLocalPassword(context.Background(), alice, carol)
	if !errors.Is(err, access.ErrResetNotRecorded) || password != "" {
		t.Errorf("reset = %q, %v; want no password and ErrResetNotRecorded", password, err)
	}
}

func mfaResetOutcomes(t *testing.T, service *access.Service) []string {
	t.Helper()
	var outcomes []string
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for _, event := range events {
				if event.Action == "user.mfa_reset" {
					outcomes = append(outcomes, event.Outcome)
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return outcomes
}

func withLocalCarol(
	t *testing.T, service *access.Service, alice access.Principal,
) access.Identity {
	t.Helper()
	carol, _, err := service.CreateLocalAccount(context.Background(), alice, "carol@example.test",
		"carol", access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	return carol
}

func TestMFAResetIsRecordedAfterTheCallerLeaves(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol := withLocalCarol(t, service, alice)
	ctx, leave := context.WithCancel(context.Background())
	accounts.afterMFAReset = leave
	if err := service.ResetLocalMFA(ctx, alice, carol); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if got := mfaResetOutcomes(t, service); !slices.Equal(got, []string{"succeeded"}) {
		t.Errorf("mfa_reset outcomes = %v, want one succeeded", got)
	}
}

func TestMFAResetOfACallerWhoLeftDoesNothing(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol := withLocalCarol(t, service, alice)
	ctx, leave := context.WithCancel(context.Background())
	leave()
	if err := service.ResetLocalMFA(ctx, alice, carol); !errors.Is(err, context.Canceled) {
		t.Errorf("reset: error = %v, want context.Canceled", err)
	}
	if len(accounts.resets) != 0 {
		t.Errorf("Dex resets = %v, want none", accounts.resets)
	}
	if got := mfaResetOutcomes(t, service); len(got) != 0 {
		t.Errorf("mfa_reset outcomes = %v, want none", got)
	}
}

// A failed reset may still have been applied in Dex.
func TestFailedMFAResetIsRecorded(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol := withLocalCarol(t, service, alice)
	ctx, leave := context.WithCancel(context.Background())
	accounts.afterMFAReset = leave
	accounts.mfaErr = dexadmin.ErrNotFound
	if err := service.ResetLocalMFA(ctx, alice, carol); !errors.Is(err, dexadmin.ErrNotFound) {
		t.Errorf("reset: error = %v, want Dex's", err)
	}
	if got := mfaResetOutcomes(t, service); !slices.Equal(got, []string{"failed"}) {
		t.Errorf("mfa_reset outcomes = %v, want one failed", got)
	}
}

// The error is reported whether or not Dex applied the reset.
func TestUnrecordedMFAResetIsReported(t *testing.T) {
	dexFailed := errors.New("dex refused the test reset")
	for name, mfaErr := range map[string]error{"dex applied": nil, "dex failed": dexFailed} {
		t.Run(name, func(t *testing.T) {
			service, alice, accounts := withAccounts(t)
			carol := withLocalCarol(t, service, alice)
			accounts.mfaErr = mfaErr
			accounts.afterMFAReset = service.Store.Close
			err := service.ResetLocalMFA(context.Background(), alice, carol)
			if err == nil || len(accounts.resets) != 1 {
				t.Fatalf("reset: error = %v, Dex resets %v; want an error after one reset",
					err, accounts.resets)
			}
			if mfaErr != nil && (!errors.Is(err, mfaErr) || err.Error() == mfaErr.Error()) {
				t.Errorf("reset: error = %v, want Dex's failure and the record's", err)
			}
		})
	}
}

func TestFailedDexDeletionIsReported(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol, _, err := service.CreateLocalAccount(context.Background(), alice, "carol@example.test",
		"carol", access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(context.Background())
	accounts.beforeDelete = leave
	accounts.deleteErr = errors.New("dex is down")
	if err := service.DeleteUser(ctx, alice, carol); !errors.Is(err, accounts.deleteErr) {
		t.Errorf("delete: error = %v, want Dex's error", err)
	}
}

func TestAdministratorsCannotDisableOrDeleteThemselves(t *testing.T) {
	service, alice, _ := withAccounts(t)
	ctx := context.Background()
	if err := service.DisableLocalAccount(ctx, alice, identity(alice)); !errors.Is(err,
		access.ErrOwnAccount) {
		t.Errorf("disable oneself: error = %v, want ErrOwnAccount", err)
	}
	if err := service.DeleteUser(ctx, alice, identity(alice)); !errors.Is(err, access.ErrOwnAccount) {
		t.Errorf("delete oneself: error = %v, want ErrOwnAccount", err)
	}
}

func TestDeletingPeople(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	ctx := context.Background()
	carol, _, err := service.CreateLocalAccount(ctx, alice, "carol@example.test", "carol",
		access.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteUser(ctx, alice, carol); err != nil {
		t.Fatalf("delete carol: %v", err)
	}
	if _, ok := userRow(t, service, carol); ok || len(accounts.deleted) != 1 {
		t.Errorf("carol still listed %v, Dex deletions %v", ok, accounts.deleted)
	}

	bob := grant(t, service, alice, "bob", access.RoleViewer)
	token := createToken(t, service, bob)
	if err := service.DeleteUser(ctx, alice, identity(bob)); err != nil {
		t.Fatalf("delete bob: %v", err)
	}
	if _, err := authenticate(service, token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("bob's token after deleting him: error = %v, want refused", err)
	}
	if len(accounts.deleted) != 1 {
		t.Errorf("deleting bob, who is not a local account, called Dex: %v", accounts.deleted)
	}
	if err := service.DeleteUser(ctx, alice, identity(bob)); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("deleting bob again: error = %v, want ErrNotFound", err)
	}
}

func TestTheLastAdministratorCannotBeDeleted(t *testing.T) {
	service, alice, _ := withAccounts(t)
	ctx := context.Background()
	bob := grant(t, service, alice, "bob", access.RoleAdministrator)
	if err := service.DeleteUser(ctx, alice, identity(bob)); err != nil {
		t.Fatalf("delete bob: %v", err)
	}
	if err := service.DeleteUser(ctx, bob, identity(alice)); !errors.Is(err,
		access.ErrLastAdministrator) {
		t.Errorf("deleting the last administrator: error = %v, want ErrLastAdministrator", err)
	}
	if n := administrators(t, service); n != 1 {
		t.Errorf("administrators = %d, want 1", n)
	}
}

// An ID token from before the lock stays valid until it expires. A new role
// must not let it back in.
func TestADisabledPersonHasNoAccessUntilReset(t *testing.T) {
	service, alice, _ := withAccounts(t)
	ctx := context.Background()
	carol, _, err := service.CreateLocalAccount(ctx, alice, "carol@example.test", "carol",
		access.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	const carolToken = "carol-oidc"
	service.Verifier = fixedVerifier{raw: carolToken, identity: carol}
	if err := service.DisableLocalAccount(ctx, alice, carol); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if err := service.SetRole(ctx, alice, carol, access.RoleOperator); err != nil {
		t.Fatalf("grant carol a role while disabled: %v", err)
	}
	if got, err := authenticate(service, carolToken); err != nil || got.Role != access.RoleNone {
		t.Errorf("disabled carol's old token = %+v, %v; want no role", got, err)
	}
	if _, err := service.ResetLocalPassword(ctx, alice, carol); err != nil {
		t.Fatalf("reset: %v", err)
	}
	// Signing in again after the reset gives a newer token.
	carol.IssuedAt = time.Now()
	service.Verifier = fixedVerifier{raw: carolToken, identity: carol}
	if got, err := authenticate(service, carolToken); err != nil || got.Role != access.RoleOperator {
		t.Errorf("carol after the reset = %+v, %v; want operator", got, err)
	}
}

// A disconnected caller must not leave an account in Dex that Ilune has no
// record of.
func TestACancelledCreateStillCleansUp(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := service.CreateLocalAccount(ctx, alice, "carol@example.test", "carol",
		access.RoleNone)
	if err == nil || len(accounts.accounts) != 0 {
		t.Errorf("error %v, accounts left %v; want the account deleted despite the cancel",
			err, accounts.accounts)
	}
}
