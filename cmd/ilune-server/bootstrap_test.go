package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
)

// bootstrapWorkspace gives the command the migrated test database and returns a workspace name that
// no other test uses, so its administrator belongs to this test.
func bootstrapWorkspace(t *testing.T) string {
	t.Helper()
	useControlPlaneDatabase(t)
	return "bootstrap-test-" + uuid.NewString()
}

func runBootstrapToken(t *testing.T, workspace string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := issueBootstrapToken(t.Context(), workspace, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// issuedToken runs the command and returns the token it printed.
func issuedToken(t *testing.T, workspace string) string {
	t.Helper()
	code, stdout, stderr := runBootstrapToken(t, workspace)
	token := strings.TrimSuffix(stdout, "\n")
	if code != cli.ExitOK || !strings.HasPrefix(token, "ilune_bootstrap_") ||
		strings.Contains(token, "\n") {
		t.Fatalf("exit code %d, stdout %q, stderr %q; want one bootstrap token", code, stdout,
			stderr)
	}
	if strings.Contains(stderr, token) {
		t.Errorf("stderr = %q, want the token on standard output only", stderr)
	}
	return token
}

// workspaceService opens the named workspace as the control plane would.
func workspaceService(t *testing.T, workspace string) *access.Service {
	t.Helper()
	service, err := openWorkspace(t.Context(), os.Getenv("ILUNE_TEST_DATABASE_URL"), workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Store.Close)
	return service
}

// claimAs presents token as a signed-in person with no role.
func claimAs(t *testing.T, service *access.Service, name, token string) error {
	t.Helper()
	return service.ClaimBootstrap(t.Context(), access.Principal{
		Workspace: service.Workspace, Kind: access.KindUser, Name: name,
		Issuer: testIssuer, Subject: name, Scope: access.ScopeRole,
	}, token)
}

func TestBootstrapTokenPrintsATokenThatMakesTheFirstAdministrator(t *testing.T) {
	workspace := bootstrapWorkspace(t)
	token := issuedToken(t, workspace)
	if err := claimAs(t, workspaceService(t, workspace), "alice", token); err != nil {
		t.Errorf("claim with the printed token: %v", err)
	}
}

func TestBootstrapTokenReplacesTheUnclaimedOne(t *testing.T) {
	workspace := bootstrapWorkspace(t)
	first := issuedToken(t, workspace)
	second := issuedToken(t, workspace)
	service := workspaceService(t, workspace)
	if err := claimAs(t, service, "mallory", first); !errors.Is(err, access.ErrInvalidClaim) {
		t.Errorf("claim with the replaced token: %v, want refused", err)
	}
	if err := claimAs(t, service, "alice", second); err != nil {
		t.Errorf("claim with the new token: %v", err)
	}
}

func TestBootstrapTokenRefusedOnceAnAdministratorExists(t *testing.T) {
	workspace := bootstrapWorkspace(t)
	if err := claimAs(t, workspaceService(t, workspace), "alice",
		issuedToken(t, workspace)); err != nil {
		t.Fatalf("claim: %v", err)
	}
	code, stdout, stderr := runBootstrapToken(t, workspace)
	if code != cli.ExitFailed || stdout != "" ||
		!strings.Contains(stderr, "an administrator already exists") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want refused", code, stdout, stderr)
	}
}

func TestBootstrapTokenSaysWhenNobodyGotTheToken(t *testing.T) {
	workspace := bootstrapWorkspace(t)
	var stderr bytes.Buffer
	code := issueBootstrapToken(t.Context(), workspace, brokenWriter{}, &stderr)
	if code != cli.ExitFailed || !strings.Contains(stderr.String(), "nobody has it") ||
		strings.Contains(stderr.String(), "ilune_bootstrap_") {
		t.Errorf("exit code %d, stderr %q; want the lost token named, not shown", code,
			stderr.String())
	}
}

func TestBootstrapTokenNeedsTheDatabaseSetting(t *testing.T) {
	useControlPlaneSettings(t, "")
	var stdout, stderr bytes.Buffer
	code := run(t.Context(), []string{"bootstrap-token"}, &stdout, &stderr)
	if code != cli.ExitUsage || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), databaseURLVariable) {
		t.Errorf("exit code %d, stdout %q, stderr %q; want the setting named", code,
			stdout.String(), stderr.String())
	}
}

func TestBootstrapTokenFailsWithoutTheDatabase(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	useControlPlaneSettings(t, "postgres://ilune@127.0.0.1:"+port+"/ilune")
	code, stdout, stderr := runBootstrapToken(t, "bootstrap-test-"+uuid.NewString())
	if code != cli.ExitFailed || stdout != "" ||
		!strings.HasPrefix(stderr, "ilune-server bootstrap-token: ") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want a failure", code, stdout, stderr)
	}
}

func TestBootstrapTokenIssuesNothingWhenCancelled(t *testing.T) {
	workspace := bootstrapWorkspace(t)
	token := issuedToken(t, workspace)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var stdout, stderr bytes.Buffer
	code := issueBootstrapToken(ctx, workspace, &stdout, &stderr)
	if code != cli.ExitFailed || stdout.Len() != 0 {
		t.Errorf("exit code %d, stdout %q, stderr %q; want a failure", code, stdout.String(),
			stderr.String())
	}
	if err := claimAs(t, workspaceService(t, workspace), "alice", token); err != nil {
		t.Errorf("claim with the earlier token: %v; want it not replaced", err)
	}
}

// startAccessFor starts the control plane's access for the named workspace and
// returns what it logged.
func startAccessFor(t *testing.T, workspace string) string {
	t.Helper()
	service := workspaceService(t, workspace)
	var log bytes.Buffer
	config := serveConfig{oidc: access.OIDCConfig{
		Issuer: testIssuer, Audience: "ilune-web", KeysURL: "http://127.0.0.1:1/keys",
	}}
	_, _, closeAccounts, err := startAccess(t.Context(), slog.New(slog.NewJSONHandler(&log, nil)),
		config, service.Store, service.Workspace)
	if err != nil {
		t.Fatalf("start access: %v", err)
	}
	closeAccounts()
	return log.String()
}

// While no administrator exists, the control plane says how to get a token and logs none. It
// cancels a token issued before it started, because an earlier version may have printed it to the
// log.
func TestTheControlPlaneNeverLogsTheBootstrapToken(t *testing.T) {
	workspace := bootstrapWorkspace(t)
	earlier := issuedToken(t, workspace)
	log := startAccessFor(t, workspace)
	if !strings.Contains(log, "no administrator exists yet") ||
		!strings.Contains(log, bootstrapTokenCommand) {
		t.Errorf("log = %s, want the bootstrap-token command named", log)
	}
	if strings.Contains(log, earlier) || strings.Contains(log, "ilune_bootstrap_") {
		t.Errorf("log = %s, want no bootstrap token", log)
	}
	service := workspaceService(t, workspace)
	if err := claimAs(t, service, "mallory", earlier); !errors.Is(err, access.ErrInvalidClaim) {
		t.Errorf("claim with a token from before the start: %v, want refused", err)
	}
	if err := claimAs(t, service, "alice", issuedToken(t, workspace)); err != nil {
		t.Errorf("claim with a token issued after the start: %v", err)
	}
	if log := startAccessFor(t, workspace); strings.Contains(log, "bootstrap") {
		t.Errorf("with an administrator, log = %s; want nothing about the bootstrap", log)
	}
}
