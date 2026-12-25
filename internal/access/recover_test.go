package access_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

// recoverer is the principal that ilune-server recover-admin uses.
func recoverer(service *access.Service) access.Principal {
	return access.Principal{
		Workspace: service.Workspace, Kind: access.KindSystem, Name: "cli:recover-admin",
	}
}

func newCarol(
	t *testing.T, service *access.Service, alice access.Principal, role access.Role,
) access.Identity {
	t.Helper()
	person, _, err := service.CreateLocalAccount(context.Background(), alice,
		"carol@example.test", "carol", role)
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	return person
}

func targetEvents(t *testing.T, service *access.Service, who access.Identity) []db.ListAuditRow {
	t.Helper()
	var events []db.ListAuditRow
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for i := len(rows) - 1; i >= 0; i-- {
				if rows[i].Target == who.Issuer+"#"+who.Subject {
					events = append(events, rows[i])
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func actions(events []db.ListAuditRow) []string {
	var got []string
	for _, event := range events {
		got = append(got, event.Action+":"+event.Outcome)
	}
	return got
}

// roleOf returns "" for a pending person.
func roleOf(t *testing.T, service *access.Service, who access.Identity) access.Role {
	t.Helper()
	return access.Role(mustUserRow(t, service, who).Role.String)
}

// The audit log must record every step, without the password.
func TestRecoveryResetsALocalAdministrator(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol := newCarol(t, service, alice, access.RoleAdministrator)
	old := accounts.accounts["user-1"]
	recovery, err := service.RecoverAdministrator(context.Background(), recoverer(service),
		[]access.Identity{{Issuer: carol.Issuer, Subject: carol.Subject}})
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if !recovery.Local || recovery.Identity.Subject != carol.Subject ||
		recovery.Identity.Name != "carol" || recovery.Password == "" ||
		recovery.Password == old || recovery.Password != accounts.accounts["user-1"] {
		t.Errorf("recovery = %+v; want carol with Dex's new password", recovery)
	}
	if len(accounts.resets) != 1 || accounts.resets[0] != "user-1" {
		t.Errorf("one-time code resets = %v, want carol's", accounts.resets)
	}
	if role := roleOf(t, service, carol); role != access.RoleAdministrator {
		t.Errorf("carol's role = %q, want administrator", role)
	}
	events := targetEvents(t, service, carol)
	want := []string{
		"user.local_account_created:succeeded", "user.password_reset:succeeded",
		"user.mfa_reset:succeeded", "user.administrator_recovered:succeeded",
	}
	if got := actions(events); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("events = %v, want %v", got, want)
	}
	last := events[len(events)-1]
	var detail map[string]any
	if err := json.Unmarshal(last.Detail, &detail); err != nil || last.Actor !=
		"system:cli:recover-admin" || detail["previous"] != "administrator" ||
		detail["local_account"] != true || detail["password_reset"] != true {
		t.Errorf("recovery event = %+v, detail %s", last, last.Detail)
	}
	for _, event := range events {
		if strings.Contains(fmt.Sprintf("%+v %s", event, event.Detail), recovery.Password) {
			t.Errorf("event %s holds the password", event.Action)
		}
	}
}

// A disabled account has no role and an unknown password.
func TestRecoveryEnablesADisabledAccount(t *testing.T) {
	service, alice, _ := withAccounts(t)
	carol := newCarol(t, service, alice, access.RoleAdministrator)
	if err := service.DisableLocalAccount(context.Background(), alice, carol); err != nil {
		t.Fatal(err)
	}
	recovery, err := service.RecoverAdministrator(context.Background(), recoverer(service),
		[]access.Identity{carol})
	row := mustUserRow(t, service, carol)
	if err != nil || recovery.Password == "" || row.DisabledAt.Valid ||
		row.Role.String != string(access.RoleAdministrator) {
		t.Errorf("recover = %+v, %v; disabled %v, role %v; want enabled administrator",
			recovery, err, row.DisabledAt.Valid, row.Role)
	}
}

// The other provider manages their password and one-time code, so Ilune resets
// nothing.
func TestRecoveryOfAProviderAccountResetsNothing(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	bob := identity(grant(t, service, alice, "bob", access.RoleViewer))
	recovery, err := service.RecoverAdministrator(context.Background(), recoverer(service),
		[]access.Identity{bob})
	if err != nil || recovery.Local || recovery.Password != "" {
		t.Fatalf("recover = %+v, %v; want granted without a password", recovery, err)
	}
	if len(accounts.resets) != 0 {
		t.Errorf("one-time code resets = %v, want none", accounts.resets)
	}
	if role := roleOf(t, service, bob); role != access.RoleAdministrator {
		t.Errorf("bob's role = %q, want administrator", role)
	}
	want := "user.role_set:succeeded user.role_set:succeeded " +
		"user.administrator_recovered:succeeded"
	if got := strings.Join(actions(targetEvents(t, service, bob)), " "); got != want {
		t.Errorf("events = %s, want %s", got, want)
	}
}

func TestRecoveryRefusesUnknownAndAmbiguousPeople(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol := newCarol(t, service, alice, access.RoleOperator)
	bob := identity(grant(t, service, alice, "bob", access.RoleViewer))
	stranger := access.Identity{Issuer: dexIssuer, Subject: dexadmin.Subject("stranger")}
	ctx := context.Background()
	for _, test := range []struct {
		name       string
		candidates []access.Identity
		want       error
	}{
		{"nobody", nil, access.ErrNotFound},
		{"unknown", []access.Identity{stranger}, access.ErrNotFound},
		{"two", []access.Identity{stranger, carol, bob}, access.ErrSeveralToRecover},
	} {
		recovery, err := service.RecoverAdministrator(ctx, recoverer(service), test.candidates)
		if !errors.Is(err, test.want) || recovery != (access.Recovery{}) {
			t.Errorf("%s: recover = %+v, %v; want %v", test.name, recovery, err, test.want)
		}
	}
	if roleOf(t, service, carol) != access.RoleOperator ||
		roleOf(t, service, bob) != access.RoleViewer || len(accounts.resets) != 0 ||
		accounts.accounts["user-1"] != "password-user-1" ||
		auditActions(t, service, access.ActionAdministratorRecovered) != 0 {
		t.Error("a refused recovery changed something")
	}
}

// Even an Administrator's session or token cannot recover. Only the command on
// the server can.
func TestOnlyTheControlPlaneRecovers(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	bob := identity(grant(t, service, alice, "bob", access.RoleViewer))
	token := access.Principal{
		Workspace: service.Workspace, Kind: access.KindAPIToken, TokenID: uuid.New(),
		Role: access.RoleAdministrator,
	}
	for _, p := range []access.Principal{alice, token} {
		recovery, err := service.RecoverAdministrator(context.Background(), p,
			[]access.Identity{bob})
		if !errors.Is(err, access.ErrForbidden) || recovery != (access.Recovery{}) {
			t.Errorf("recover as %s: %+v, %v; want ErrForbidden", p.Kind, recovery, err)
		}
	}
	if roleOf(t, service, bob) != access.RoleViewer || len(accounts.resets) != 0 {
		t.Error("a refused recovery changed something")
	}
}

func refuseRecoveryEvents(t *testing.T, service *access.Service) {
	t.Helper()
	conn := testConnection(t)
	ctx := context.Background()
	name := "refuse_recovery_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := conn.Exec(ctx, fmt.Sprintf(`
		CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.workspace_id = '%[2]s' AND NEW.action = '%[3]s' THEN
				RAISE EXCEPTION 'recovery refused by the test';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER %[1]s BEFORE INSERT ON audit_events
			FOR EACH ROW EXECUTE FUNCTION %[1]s();`,
		name, service.Workspace, access.ActionAdministratorRecovered)); err != nil {
		t.Fatalf("refuse recovery events: %v", err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, fmt.Sprintf(`DROP TRIGGER %[1]s ON audit_events;
			DROP FUNCTION %[1]s();`, name)); err != nil {
			t.Errorf("drop the trigger: %v", err)
		}
	})
}

// At worst, the account is left with a password that nobody knows until the
// recovery runs again.
func TestAFailedRecoveryGrantsNothing(t *testing.T) {
	for _, test := range []struct {
		name string
		fail func(*testing.T, *access.Service, *fakeAccounts)
		// events lists the audit events after the account was created.
		events string
		want   error
	}{
		{"password reset fails", func(_ *testing.T, _ *access.Service, f *fakeAccounts) {
			delete(f.accounts, "user-1")
		}, "", dexadmin.ErrNotFound},
		{"one-time code reset fails", func(_ *testing.T, _ *access.Service, f *fakeAccounts) {
			f.mfaErr = errors.New("dex is down")
		}, "user.password_reset:succeeded user.mfa_reset:failed", nil},
		{
			"grant fails", func(t *testing.T, s *access.Service, _ *fakeAccounts) {
				t.Helper()
				refuseRecoveryEvents(t, s)
			}, "user.password_reset:succeeded user.mfa_reset:succeeded",
			access.ErrRecoveryNotGranted,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, alice, accounts := withAccounts(t)
			carol := newCarol(t, service, alice, access.RoleOperator)
			test.fail(t, service, accounts)
			recovery, err := service.RecoverAdministrator(context.Background(),
				recoverer(service), []access.Identity{carol})
			if err == nil || (test.want != nil && !errors.Is(err, test.want)) ||
				recovery != (access.Recovery{}) {
				t.Errorf("recover = %+v, %v; want a failure without a password", recovery, err)
			}
			if role := roleOf(t, service, carol); role != access.RoleOperator {
				t.Errorf("carol's role = %q, want operator still", role)
			}
			events := actions(targetEvents(t, service, carol))[1:]
			if got := strings.Join(events, " "); got != test.events {
				t.Errorf("events = %q, want %q", got, test.events)
			}
		})
	}
}

// A caller who disconnects after Dex has started does not leave the recovery
// half done.
func TestRecoveryOfACallerWhoLeft(t *testing.T) {
	service, alice, accounts := withAccounts(t)
	carol := newCarol(t, service, alice, access.RoleOperator)
	ctx, leave := context.WithCancel(context.Background())
	leave()
	if _, err := service.RecoverAdministrator(ctx, recoverer(service),
		[]access.Identity{carol}); !errors.Is(err, context.Canceled) {
		t.Errorf("recover after leaving: %v, want cancelled", err)
	}
	if accounts.accounts["user-1"] != "password-user-1" || len(accounts.resets) != 0 ||
		roleOf(t, service, carol) != access.RoleOperator {
		t.Error("a recovery whose caller had left changed something")
	}

	ctx, leave = context.WithCancel(context.Background())
	accounts.afterReset = leave
	recovery, err := service.RecoverAdministrator(ctx, recoverer(service),
		[]access.Identity{carol})
	if err != nil || recovery.Password != accounts.accounts["user-1"] ||
		len(accounts.resets) != 1 || roleOf(t, service, carol) != access.RoleAdministrator {
		t.Errorf("recover = %+v, %v; resets %v; want it finished", recovery, err,
			accounts.resets)
	}
}
