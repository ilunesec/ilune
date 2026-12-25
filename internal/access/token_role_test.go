package access_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
)

func createTokenWithRole(
	t *testing.T, service *access.Service, p access.Principal, role access.Role,
) string {
	t.Helper()
	token, err := service.CreateAPIToken(context.Background(), p,
		access.TokenRequest{Name: "ci-" + string(role), Lifetime: time.Hour, Role: role})
	if err != nil {
		t.Fatalf("create a %s token as %s: %v", role, p.Name, err)
	}
	if token.Role != role {
		t.Fatalf("created token role = %q, want %q", token.Role, role)
	}
	return token.Value
}

func TestLoweringTheCreatorStopsOnlyTokensAboveTheirNewRole(t *testing.T) {
	service, alice := newService(t)
	bob := grant(t, service, alice, "bob", access.RoleAdministrator)
	viewerToken := createTokenWithRole(t, service, bob, access.RoleViewer)
	operatorToken := createTokenWithRole(t, service, bob, access.RoleOperator)

	want := map[string]access.Role{viewerToken: access.RoleViewer, operatorToken: access.RoleOperator}
	grant(t, service, alice, "bob", access.RoleOperator)
	for token, role := range want {
		if got, err := authenticate(service, token); err != nil || got.Role != role {
			t.Errorf("%s token after lowering bob to operator = %+v, %v; want it acting as %s",
				role, got, err, role)
		}
	}

	grant(t, service, alice, "bob", access.RoleViewer)
	if _, err := authenticate(service, operatorToken); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("operator token after lowering bob to viewer: error = %v, want refused", err)
	}
	if got, err := authenticate(service, viewerToken); err != nil || got.Role != access.RoleViewer {
		t.Errorf("viewer token after lowering bob to viewer = %+v, %v; want it working", got, err)
	}
}

func TestATokenRoleAboveTheCallerIsRefused(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	bob := grant(t, service, alice, "bob", access.RoleOperator)
	for _, role := range []access.Role{access.RoleAdministrator, "root"} {
		_, err := service.CreateAPIToken(ctx, bob,
			access.TokenRequest{Name: "ci", Lifetime: time.Hour, Role: role})
		if !errors.Is(err, access.ErrTokenRoleAboveCaller) {
			t.Errorf("operator asking for a %q token: error = %v, want ErrTokenRoleAboveCaller",
				role, err)
		}
	}
	tokens, err := service.ListAPITokens(ctx, bob)
	if err != nil || len(tokens) != 0 {
		t.Errorf("tokens after refused requests = %d, %v; want none", len(tokens), err)
	}
}

// A leaked Viewer token must not be able to revoke its creator's other tokens
// or retire their scanners.
func TestATokenRevokesOnlyTokensUpToItsRole(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	adminToken, err := service.CreateAPIToken(ctx, alice,
		access.TokenRequest{Name: "admin", Lifetime: time.Hour})
	if err != nil {
		t.Fatalf("create alice's administrator token: %v", err)
	}
	reportToken, err := service.CreateAPIToken(ctx, alice,
		access.TokenRequest{Name: "report", Lifetime: time.Hour, Role: access.RoleViewer})
	if err != nil {
		t.Fatalf("create alice's viewer token: %v", err)
	}
	report, err := authenticate(service, reportToken.Value)
	if err != nil {
		t.Fatalf("authenticate the viewer token: %v", err)
	}
	err = service.RevokeAPIToken(ctx, report, adminToken.ID)
	if !errors.Is(err, access.ErrNotFound) {
		t.Errorf("viewer token revoking an administrator token: error = %v, want ErrNotFound", err)
	}
	if _, err := authenticate(service, adminToken.Value); err != nil {
		t.Errorf("administrator token after the refused revoke: %v, want it working", err)
	}
	source(t, service, "entra-prod")
	scannerToken, _ := addScanner(t, service, alice, "entra-prod")
	if retired(t, service, scannerToken.ScannerID) {
		t.Fatal("the scanner is retired before the revoke")
	}
	err = service.RevokeAPIToken(ctx, report, scannerToken.ID)
	if !errors.Is(err, access.ErrNotFound) {
		t.Errorf("viewer token revoking a scanner's token: error = %v, want ErrNotFound", err)
	}
	if retired(t, service, scannerToken.ScannerID) {
		t.Error("a viewer token retired its creator's scanner")
	}
	if _, err := authenticate(service, scannerToken.Value); err != nil {
		t.Errorf("scanner token after the refused revoke: %v, want it working", err)
	}
	if err := service.RevokeAPIToken(ctx, report, reportToken.ID); err != nil {
		t.Errorf("viewer token revoking itself: %v", err)
	}
	if err := service.RevokeAPIToken(ctx, alice, adminToken.ID); err != nil {
		t.Errorf("alice revoking her administrator token: %v", err)
	}
}
