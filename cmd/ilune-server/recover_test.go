package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/dexidp/dex/api/v2"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

func (f *accountsDex) ListPasswords(context.Context, *api.ListPasswordReq,
) (*api.ListPasswordResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	response := &api.ListPasswordResp{}
	for _, password := range f.passwords {
		response.Passwords = append(response.Passwords, password)
	}
	return response, nil
}

func (f *accountsDex) ListUserIdentities(context.Context, *api.ListUserIdentitiesReq,
) (*api.ListUserIdentitiesResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &api.ListUserIdentitiesResp{Identities: f.identities}, nil
}

func (f *accountsDex) UpdatePassword(_ context.Context, req *api.UpdatePasswordReq,
) (*api.UpdatePasswordResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "update password")
	password, ok := f.passwords[req.GetEmail()]
	if !ok {
		return &api.UpdatePasswordResp{NotFound: true}, nil
	}
	password.Hash = req.GetNewHash()
	return &api.UpdatePasswordResp{}, nil
}

func (f *accountsDex) TerminateSessionsByUser(_ context.Context,
	req *api.TerminateSessionsByUserReq,
) (*api.TerminateSessionsByUserResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "end sessions "+req.GetUserId())
	return &api.TerminateSessionsByUserResp{}, nil
}

func (f *accountsDex) ResetMFA(_ context.Context, req *api.ResetMFAReq,
) (*api.ResetMFAResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "reset mfa "+req.GetUserId()+"/"+req.GetConnectorId())
	return &api.ResetMFAResp{}, nil
}

// takeCalls returns the changes Dex was asked to make since the last takeCalls.
func (f *accountsDex) takeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

// signInWith adds a person who signed in through a provider to Dex, and
// returns their subject.
func (f *accountsDex) signInWith(email string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	userID := uuid.NewString()
	f.identities = append(f.identities, &api.UserIdentity{
		UserId: userID, ConnectorId: "ilune-github-x", Email: email, EmailVerified: true,
	})
	var message []byte
	message = protowire.AppendTag(message, 1, protowire.BytesType)
	message = protowire.AppendString(message, userID)
	message = protowire.AppendTag(message, 2, protowire.BytesType)
	message = protowire.AppendString(message, "ilune-github-x")
	return base64.RawURLEncoding.EncodeToString(message)
}

// localAccount creates a local account with create-account and returns its
// subject.
func localAccount(t *testing.T, dex *accountsDex, email string) string {
	t.Helper()
	if code, _, stderr := runCreateAccount(t, "--email", email, "--username", "carol"); code !=
		cli.ExitOK {
		t.Fatalf("create-account: exit code %d, stderr %q", code, stderr)
	}
	dex.takeCalls()
	return dexadmin.Subject(dex.account(email).GetUserId())
}

// recordPerson gives the person with subject a role in the default workspace,
// as if they had signed in and an administrator had granted it.
func recordPerson(t *testing.T, subject string, role access.Role) access.Identity {
	t.Helper()
	service := workspaceService(t, store.DefaultWorkspace)
	who := access.Identity{Issuer: testIssuer, Subject: subject, Name: "carol"}
	err := service.SetRole(t.Context(), access.Principal{
		Workspace: service.Workspace, Kind: access.KindSystem, Name: "test",
	}, who, role)
	if err != nil {
		t.Fatalf("grant %s: %v", role, err)
	}
	return who
}

// roleIn returns a person's role in the default workspace. It is "" while the person is pending.
func roleIn(t *testing.T, who access.Identity) string {
	t.Helper()
	service := workspaceService(t, store.DefaultWorkspace)
	var role string
	err := service.Store.InWorkspace(t.Context(), service.Workspace, func(q *db.Queries) error {
		user, err := q.FindUser(t.Context(), db.FindUserParams{
			Issuer: who.Issuer, Subject: who.Subject,
		})
		role = user.Role.String
		return err
	})
	if err != nil {
		t.Fatalf("read the role: %v", err)
	}
	return role
}

// eventsAbout returns the default workspace's audit events about who.
func eventsAbout(t *testing.T, who access.Identity) []db.ListAuditRow {
	t.Helper()
	database := openTestDatabase(t)
	workspace, err := database.EnsureWorkspace(t.Context(), store.DefaultWorkspace)
	if err != nil {
		t.Fatal(err)
	}
	var events []db.ListAuditRow
	err = database.InWorkspace(t.Context(), workspace, func(q *db.Queries) error {
		rows, err := q.ListAudit(t.Context(), db.ListAuditParams{PageSize: 1000})
		for _, row := range rows {
			if row.Target == who.Issuer+"#"+who.Subject {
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

func runRecoverAdmin(t *testing.T, ctx context.Context, email string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"recover-admin", "--email", email}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// Nobody has to sign in to run the command. It gives a local account a new password, ends its
// sessions, clears its one-time code and grants the Administrator role. Dex keeps a hash of the
// password.
func TestRecoverAdminResetsALocalAccountAndGrantsTheRole(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	carol := recordPerson(t, localAccount(t, dex, email), access.RoleViewer)
	code, stdout, stderr := runRecoverAdmin(t, t.Context(), strings.ToUpper(email))
	if code != cli.ExitOK {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	password := strings.TrimSuffix(stdout, "\n")
	if strings.ContainsAny(password, " \n") || len(password) < 32 ||
		bcrypt.CompareHashAndPassword(dex.account(email).GetHash(), []byte(password)) != nil {
		t.Errorf("stdout = %q, want the password Dex now has a hash of", stdout)
	}
	userID := dex.account(email).GetUserId()
	want := fmt.Sprint([]string{
		"end sessions " + userID, "update password",
		"reset mfa " + userID + "/local",
	})
	if got := fmt.Sprint(dex.takeCalls()); got != want {
		t.Errorf("Dex calls = %s, want %s", got, want)
	}
	if role := roleIn(t, carol); role != string(access.RoleAdministrator) {
		t.Errorf("role = %q, want administrator", role)
	}
	if !strings.Contains(stderr, "granted the Administrator role") ||
		!strings.Contains(stderr, carol.Subject) {
		t.Errorf("stderr = %q, want the grant and the subject named", stderr)
	}
}

// The password goes only to standard output, not to standard error or the audit log. The audit log
// records the command as the actor.
func TestRecoverAdminNeverLogsOrRecordsThePassword(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	carol := recordPerson(t, localAccount(t, dex, email), access.RoleAdministrator)
	code, stdout, stderr := runRecoverAdmin(t, t.Context(), email)
	password := strings.TrimSuffix(stdout, "\n")
	if code != cli.ExitOK || password == "" || strings.Contains(stderr, password) {
		t.Fatalf("exit code %d, stderr %q; want the password on standard output only", code,
			stderr)
	}
	var recovered int
	for _, event := range eventsAbout(t, carol) {
		if strings.Contains(fmt.Sprintf("%+v %s", event, event.Detail), password) {
			t.Errorf("the %s event holds the password", event.Action)
		}
		if event.Action != access.ActionAdministratorRecovered {
			continue
		}
		recovered++
		var detail map[string]any
		if event.Actor != "system:"+recoverAdminActor ||
			json.Unmarshal(event.Detail, &detail) != nil || detail["password_reset"] != true {
			t.Errorf("recovery event = %+v, detail %s", event, event.Detail)
		}
	}
	if recovered != 1 {
		t.Errorf("%d recovery events, want 1", recovered)
	}
}

// A person who signs in through another provider is granted the role. Ilune has no password or
// one-time code of theirs to reset.
func TestRecoverAdminGrantsAProviderAccountWithoutAReset(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	bob := recordPerson(t, dex.signInWith(email), access.RoleViewer)
	code, stdout, stderr := runRecoverAdmin(t, t.Context(), email)
	if code != cli.ExitOK || stdout != "" || !strings.Contains(stderr, "nothing was reset") ||
		!strings.Contains(stderr, "ilune-github-x") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want granted without a password", code,
			stdout, stderr)
	}
	if calls := dex.takeCalls(); len(calls) != 0 {
		t.Errorf("Dex calls = %v, want none", calls)
	}
	if role := roleIn(t, bob); role != string(access.RoleAdministrator) {
		t.Errorf("role = %q, want administrator", role)
	}
}

// Nobody is recovered unless the address matches exactly one person that Ilune has a record of. A
// local account that never signed in has no record.
func TestRecoverAdminRefusesUnknownAndAmbiguousAddresses(t *testing.T) {
	dex := startControlPlane(t)
	unknown, unrecorded, shared := newEmail(), newEmail(), newEmail()
	localAccount(t, dex, unrecorded)
	recordPerson(t, localAccount(t, dex, shared), access.RoleViewer)
	recordPerson(t, dex.signInWith(shared), access.RoleViewer)
	for email, want := range map[string]string{
		unknown: "nobody in Ilune", unrecorded: "nobody in Ilune", shared: "more than one",
	} {
		code, stdout, stderr := runRecoverAdmin(t, t.Context(), email)
		if code != cli.ExitFailed || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q; want %q", email, code, stdout,
				stderr, want)
		}
	}
	if calls := dex.takeCalls(); len(calls) != 0 {
		t.Errorf("Dex calls = %v, want none", calls)
	}
}

func TestRecoverAdminRefusesABadAddress(t *testing.T) {
	code, stdout, stderr := runRecoverAdmin(t, t.Context(), "Carol <carol@example.test>")
	if code != cli.ExitUsage || stdout != "" || !strings.Contains(stderr, "--email") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want a usage error", code, stdout, stderr)
	}
}

func TestRecoverAdminNeedsTheDatabaseSetting(t *testing.T) {
	dex := startAccountsDex(t)
	useControlPlaneSettings(t, "")
	code, stdout, stderr := runRecoverAdmin(t, t.Context(), "carol@example.test")
	if code != cli.ExitFailed || stdout != "" || !strings.Contains(stderr, databaseURLVariable) {
		t.Errorf("exit code %d, stdout %q, stderr %q; want the setting named", code, stdout,
			stderr)
	}
	if calls := dex.takeCalls(); len(calls) != 0 {
		t.Errorf("Dex calls = %v, want none", calls)
	}
}

// closedPortDatabase is a database setting for a port nothing listens on.
func closedPortDatabase(t *testing.T) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	return "postgres://ilune@127.0.0.1:" + port + "/ilune"
}

func TestRecoverAdminChangesNothingWithoutTheDatabase(t *testing.T) {
	dex := startAccountsDex(t)
	useControlPlaneSettings(t, closedPortDatabase(t))
	dex.passwords["carol@example.test"] = &api.Password{
		Email: "carol@example.test", UserId: "carol",
	}
	code, stdout, stderr := runRecoverAdmin(t, t.Context(), "carol@example.test")
	if code != cli.ExitFailed || stdout != "" ||
		!strings.HasPrefix(stderr, "ilune-server recover-admin: ") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want a failure", code, stdout, stderr)
	}
	if calls := dex.takeCalls(); len(calls) != 0 {
		t.Errorf("Dex calls = %v, want none", calls)
	}
}

// An operator who interrupts the command before it starts changes nothing.
func TestRecoverAdminStopsWhenCancelled(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	carol := recordPerson(t, localAccount(t, dex, email), access.RoleViewer)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	code, stdout, _ := runRecoverAdmin(t, ctx, email)
	if code != cli.ExitFailed || stdout != "" {
		t.Errorf("exit code %d, stdout %q; want a failure", code, stdout)
	}
	if calls := dex.takeCalls(); len(calls) != 0 || roleIn(t, carol) !=
		string(access.RoleViewer) {
		t.Errorf("Dex calls %v, role %q; want nothing changed", calls, roleIn(t, carol))
	}
}

func TestRecoverAdminSaysWhenNobodyGotThePassword(t *testing.T) {
	dex := startControlPlane(t)
	email := newEmail()
	recordPerson(t, localAccount(t, dex, email), access.RoleViewer)
	var stderr bytes.Buffer
	code := run(t.Context(), []string{"recover-admin", "--email", email}, brokenWriter{},
		&stderr)
	if code != cli.ExitFailed || !strings.Contains(stderr.String(), "nobody has it") ||
		!strings.Contains(stderr.String(), "run the command again") {
		t.Errorf("exit code %d, stderr %q; want the lost password named", code, stderr.String())
	}
}
