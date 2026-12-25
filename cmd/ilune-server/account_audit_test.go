package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

const (
	// testIssuer is the OIDC issuer in the test settings.
	testIssuer = "https://dex.example.test/dex"
	// unusedDatabase is a database setting for tests that stop before using it.
	unusedDatabase = "postgres://ilune@127.0.0.1:1/ilune"
)

// startControlPlane starts the fake Dex, sets the control plane's settings with the test database,
// and returns the fake.
func startControlPlane(t *testing.T) *accountsDex {
	t.Helper()
	dex := startAccountsDex(t)
	useControlPlaneDatabase(t)
	return dex
}

// useControlPlaneDatabase sets the settings that the ilune-server container has, other than Dex's,
// with the migrated test database.
func useControlPlaneDatabase(t *testing.T) {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run create-account's tests; CI always sets it")
	}
	database := openTestDatabase(t)
	if err := database.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	useControlPlaneSettings(t, url)
}

// useControlPlaneSettings sets the control plane's settings other than Dex's,
// with databaseURL as its database.
func useControlPlaneSettings(t *testing.T, databaseURL string) {
	t.Helper()
	t.Setenv(databaseURLVariable, databaseURL)
	t.Setenv(databaseURLVariable+cli.FileSuffix, "")
	t.Setenv("ILUNE_OIDC_ISSUER", testIssuer)
	t.Setenv("ILUNE_OIDC_AUDIENCE", "ilune-web")
	t.Setenv("ILUNE_TRUSTED_PROXIES", "")
}

func openTestDatabase(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(t.Context(), os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("open the test database: %v", err)
	}
	t.Cleanup(database.Close)
	return database
}

// accountEvents returns the default workspace's local-account events for email.
func accountEvents(t *testing.T, email string) []db.ListAuditRow {
	t.Helper()
	ctx := context.Background()
	database := openTestDatabase(t)
	workspace, err := database.EnsureWorkspace(ctx, store.DefaultWorkspace)
	if err != nil {
		t.Fatal(err)
	}
	var events []db.ListAuditRow
	err = database.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		rows, err := q.ListAudit(ctx, db.ListAuditParams{PageSize: 1000})
		for _, row := range rows {
			var detail map[string]any
			if json.Unmarshal(row.Detail, &detail) == nil && detail["email"] == email &&
				row.Action == access.ActionLocalAccountCreated {
				events = append(events, row)
			}
		}
		return err
	})
	if err != nil {
		t.Fatalf("read the audit log: %v", err)
	}
	return events
}

// newEmail returns an address that no earlier run used, so its audit events belong to this test.
func newEmail() string {
	return "carol-" + uuid.NewString() + "@example.test"
}

// refuseAccountEvents makes the database refuse local-account events for
// email until the test ends.
func refuseAccountEvents(t *testing.T, email string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	exec := func(statements string) {
		t.Helper()
		if _, err := conn.Exec(ctx, statements); err != nil {
			t.Fatalf("%s: %v", statements, err)
		}
	}
	name := "refuse_account_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	exec(fmt.Sprintf(`CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.detail->>'email' = '%[2]s' THEN
				RAISE EXCEPTION 'audit refused by the test';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER %[1]s BEFORE INSERT ON audit_events
			FOR EACH ROW EXECUTE FUNCTION %[1]s();`, name, email))
	t.Cleanup(func() {
		exec(fmt.Sprintf(`DROP TRIGGER %[1]s ON audit_events; DROP FUNCTION %[1]s();`, name))
		if err := conn.Close(ctx); err != nil {
			t.Errorf("close the test connection: %v", err)
		}
	})
}

func TestCreateAccountRecordsTheAccountInTheAuditLog(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	code, stdout, stderr := runCreateAccount(t, "--email", email, "--username", "carol")
	if code != cli.ExitOK {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	events := accountEvents(t, email)
	if len(events) != 1 {
		t.Fatalf("%d events for the account, want 1", len(events))
	}
	event := events[0]
	subject := dexadmin.Subject(dex.account(email).GetUserId())
	if event.Actor != "system:"+createAccountActor || event.Outcome != access.OutcomeSucceeded ||
		event.Target != testIssuer+"#"+subject {
		t.Errorf("event = %+v, want the command creating %s", event, subject)
	}
	var detail map[string]any
	if err := json.Unmarshal(event.Detail, &detail); err != nil || len(detail) != 2 ||
		detail["subject"] != subject {
		t.Errorf("detail = %s, want the email and subject alone", event.Detail)
	}
	password := strings.TrimSuffix(stdout, "\n")
	if strings.Contains(fmt.Sprintf("%+v %s", event, event.Detail), password) {
		t.Error("the audit event holds the password")
	}
}

func TestCreateAccountRecordsNothingDexRefuses(t *testing.T) {
	startControlPlane(t)
	email := newEmail()
	if code, _, stderr := runCreateAccount(t, "--email", email, "--username", "carol"); code !=
		cli.ExitOK {
		t.Fatalf("first: exit code %d, stderr %q", code, stderr)
	}
	if code, _, _ := runCreateAccount(t, "--email", email, "--username", "carol2"); code !=
		cli.ExitFailed {
		t.Fatalf("second: exit code %d, want refused", code)
	}
	if events := accountEvents(t, email); len(events) != 1 {
		t.Errorf("%d events, want only the first account's", len(events))
	}
}

func TestCreateAccountSaysWhenTheAccountIsUnaudited(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	refuseAccountEvents(t, email)
	code, stdout, stderr := runCreateAccount(t, "--email", email, "--username", "carol")
	if code != cli.ExitFailed {
		t.Errorf("exit code %d, want a failure", code)
	}
	account := dex.account(email)
	if account == nil {
		t.Fatal("Dex has no account; the audit failure must come after Dex created it")
	}
	password := strings.TrimSuffix(stdout, "\n")
	if strings.Count(stdout, "\n") != 1 || len(password) < 32 {
		t.Errorf("stdout = %q, want the password once", stdout)
	}
	subject := dexadmin.Subject(account.GetUserId())
	if !strings.Contains(stderr, "exists unaudited") || !strings.Contains(stderr, subject) ||
		!strings.Contains(stderr, "audit refused by the test") ||
		strings.Contains(stderr, "shown only this once") || strings.Contains(stderr, password) {
		t.Errorf("stderr = %q, want the account named as unaudited, without the password",
			stderr)
	}
	if events := accountEvents(t, email); len(events) != 0 {
		t.Errorf("%d events, want none", len(events))
	}
}

func TestCreateAccountSaysBothWhenThePasswordAndTheRecordAreLost(t *testing.T) {
	startControlPlane(t)
	email := newEmail()
	refuseAccountEvents(t, email)
	var stderr strings.Builder
	code := run(t.Context(), []string{"create-account", "--email", email, "--username", "c"},
		brokenWriter{}, &stderr)
	if code != cli.ExitFailed || !strings.Contains(stderr.String(), "nobody has it") ||
		!strings.Contains(stderr.String(), "exists unaudited") {
		t.Errorf("exit code %d, stderr %q; want both failures named", code, stderr.String())
	}
}

func TestCreateAccountCreatesNothingWithoutTheDatabase(t *testing.T) {
	dex := startControlPlane(t)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	t.Setenv(databaseURLVariable, "postgres://ilune@127.0.0.1:"+port+"/ilune")
	code, stdout, stderr := runCreateAccount(t, "--email", "carol@example.test",
		"--username", "carol")
	if code != cli.ExitFailed || stdout != "" || dex.carol() != nil ||
		!strings.Contains(stderr, "database") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want nothing created", code, stdout, stderr)
	}
}
