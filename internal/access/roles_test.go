package access_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/store/db"
)

func TestRoleOrder(t *testing.T) {
	order := []access.Role{
		access.RoleNone, access.RoleViewer, access.RoleOperator, access.RoleAdministrator,
	}
	for i, have := range order {
		for j, want := range order {
			if got := have.AtLeast(want); got != (i >= j) {
				t.Errorf("%q.AtLeast(%q) = %v, want %v", have, want, got, i >= j)
			}
		}
	}
	if access.Role("root").AtLeast(access.RoleViewer) {
		t.Error("an unknown role grants viewer")
	}
}

func TestParseRole(t *testing.T) {
	for _, name := range []string{"", "viewer", "operator", "administrator"} {
		if role, err := access.ParseRole(name); err != nil || string(role) != name {
			t.Errorf("ParseRole(%q) = %q, %v", name, role, err)
		}
	}
	for _, name := range []string{"admin", "Viewer", "signed-in"} {
		if _, err := access.ParseRole(name); err == nil {
			t.Errorf("ParseRole(%q) accepted an unknown role", name)
		}
	}
}

// grant gives a person a role and returns the principal they sign in as.
func grant(t *testing.T, service *access.Service, alice access.Principal, name string,
	role access.Role,
) access.Principal {
	t.Helper()
	person := user(service.Workspace, name)
	if err := service.SetRole(context.Background(), alice, identity(person), role); err != nil {
		t.Fatalf("grant %s %s: %v", name, role, err)
	}
	person.Role = role
	return person
}

func createToken(t *testing.T, service *access.Service, p access.Principal) string {
	t.Helper()
	token, err := service.CreateAPIToken(context.Background(), p,
		access.TokenRequest{Name: "ci", Lifetime: time.Hour})
	if err != nil {
		t.Fatalf("create a token as %s: %v", p.Name, err)
	}
	return token.Value
}

func authenticate(service *access.Service, token string) (access.Principal, error) {
	return service.Authenticate(context.Background(), "Bearer "+token)
}

func TestATokenCarriesItsCreatorsRole(t *testing.T) {
	service, alice := newService(t)
	bob := grant(t, service, alice, "bob", access.RoleOperator)
	got, err := authenticate(service, createToken(t, service, bob))
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if got.Kind != access.KindAPIToken || got.Role != access.RoleOperator ||
		got.Issuer != bob.Issuer || got.Subject != bob.Subject {
		t.Errorf("token principal = %+v, want an operator token created by bob", got)
	}
}

// Granting the role again does not bring revoked tokens back.
func TestChangingARoleStopsTokensAboveIt(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	bob := grant(t, service, alice, "bob", access.RoleViewer)
	viewerToken := createToken(t, service, bob)
	bob = grant(t, service, alice, "bob", access.RoleOperator)
	operatorToken := createToken(t, service, bob)

	bob = grant(t, service, alice, "bob", access.RoleViewer)
	if _, err := authenticate(service, operatorToken); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("operator token after lowering bob to viewer: error = %v, want refused", err)
	}
	if got, err := authenticate(service, viewerToken); err != nil || got.Role != access.RoleViewer {
		t.Errorf("viewer token after lowering bob to viewer = %+v, %v; want it working", got, err)
	}

	if err := service.RemoveRole(ctx, alice, identity(bob)); err != nil {
		t.Fatalf("remove bob's role: %v", err)
	}
	grant(t, service, alice, "bob", access.RoleOperator)
	for name, token := range map[string]string{"viewer": viewerToken, "operator": operatorToken} {
		if _, err := authenticate(service, token); !errors.Is(err, access.ErrUnauthenticated) {
			t.Errorf("%s token after removing and regranting bob: error = %v, want refused",
				name, err)
		}
	}
	tokens, err := service.ListAPITokens(ctx, alice)
	if err != nil {
		t.Fatalf("list tokens: %v", err)
	}
	for _, token := range tokens {
		if !token.RevokedAt.Valid {
			t.Errorf("token %s was not revoked", token.Name)
		}
	}
}

// This holds even if the role changed without the token being revoked.
func TestATokenAboveItsCreatorsRoleIsRefused(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	bob := grant(t, service, alice, "bob", access.RoleOperator)
	token := createToken(t, service, bob)
	err := service.Store.InWorkspace(ctx, service.Workspace, func(q *db.Queries) error {
		return q.SetRole(ctx, db.SetRoleParams{
			WorkspaceID: service.Workspace, Issuer: bob.Issuer, Subject: bob.Subject,
			Role: string(access.RoleViewer), GrantedBy: "test",
		})
	})
	if err != nil {
		t.Fatalf("lower bob directly: %v", err)
	}
	if _, err := authenticate(service, token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("token above its creator's role: error = %v, want refused", err)
	}
}

func TestOnlyAPersonWithARoleCreatesTokens(t *testing.T) {
	service, alice := newService(t)
	tokenPrincipal, err := authenticate(service, createToken(t, service, alice))
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	pending := user(service.Workspace, "carol")
	for name, p := range map[string]access.Principal{"token": tokenPrincipal, "pending": pending} {
		_, err := service.CreateAPIToken(context.Background(), p,
			access.TokenRequest{Name: "ci", Lifetime: time.Hour})
		if !errors.Is(err, access.ErrForbidden) {
			t.Errorf("a %s caller created a token: error = %v, want ErrForbidden", name, err)
		}
	}
}

func TestTokensAreListedAndRevokedByTheirOwner(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	bob := grant(t, service, alice, "bob", access.RoleViewer)
	carol := grant(t, service, alice, "carol", access.RoleViewer)
	createToken(t, service, alice)
	createToken(t, service, bob)
	createToken(t, service, carol)

	count := func(p access.Principal) int {
		tokens, err := service.ListAPITokens(ctx, p)
		if err != nil {
			t.Fatalf("list tokens as %s: %v", p.Name, err)
		}
		return len(tokens)
	}
	if n := count(bob); n != 1 {
		t.Errorf("bob sees %d tokens, want his 1", n)
	}
	if n := count(alice); n != 3 {
		t.Errorf("alice, an administrator, sees %d tokens, want 3", n)
	}

	carols, err := service.ListAPITokens(ctx, carol)
	if err != nil || len(carols) != 1 {
		t.Fatalf("carol's tokens = %v, %v", carols, err)
	}
	if err := service.RevokeAPIToken(ctx, bob, carols[0].ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("bob revoking carol's token: error = %v, want ErrNotFound", err)
	}
	if err := service.RevokeAPIToken(ctx, alice, carols[0].ID); err != nil {
		t.Errorf("alice revoking carol's token: %v", err)
	}
}

const daveToken = "dave-token"

type fixedVerifier struct {
	raw      string
	identity access.Identity
}

func (v fixedVerifier) Verify(_ context.Context, raw string) (access.Identity, error) {
	if raw != v.raw {
		return access.Identity{}, errors.New("unknown token")
	}
	return v.identity, nil
}

// Pending people are listed so that an administrator can grant them a role.
func TestSigningInWithoutARoleMakesAPendingUser(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	dave := access.Identity{Issuer: "https://idp.example.test", Subject: "dave", Name: "Dave"}
	service.Verifier = fixedVerifier{raw: daveToken, identity: dave}

	got, err := authenticate(service, daveToken)
	if err != nil || got.Role != access.RoleNone {
		t.Fatalf("pending sign-in = %+v, %v; want no role", got, err)
	}
	var users []db.ListUsersRow
	err = service.Store.InWorkspace(ctx, service.Workspace, func(q *db.Queries) error {
		users, err = q.ListUsers(ctx, 10)
		return err
	})
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if len(users) != 2 || users[0].Subject != "dave" || users[0].Role.Valid ||
		users[0].Name != "Dave" || !users[0].FirstSeenAt.Valid {
		t.Fatalf("users = %+v, want dave first, pending and seen", users)
	}

	if err := service.SetRole(ctx, alice, dave, access.RoleOperator); err != nil {
		t.Fatalf("grant dave: %v", err)
	}
	if got, err := authenticate(service, daveToken); err != nil || got.Role != access.RoleOperator {
		t.Errorf("sign-in after the grant = %+v, %v; want operator", got, err)
	}
}

func TestRemovingARoleNobodyHasIsNotFound(t *testing.T) {
	service, alice := newService(t)
	nobody := identity(user(service.Workspace, "nobody"))
	err := service.RemoveRole(context.Background(), alice, nobody)
	if !errors.Is(err, access.ErrNotFound) {
		t.Errorf("removing a role nobody has: error = %v, want ErrNotFound", err)
	}
}

// Who granted the role and when must not change.
func TestGrantingTheSameRoleChangesNothing(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	carol := grant(t, service, alice, "carol", access.RoleAdministrator)
	bob := grant(t, service, alice, "bob", access.RoleOperator)
	before := mustUserRow(t, service, identity(bob))
	audited := auditActions(t, service, "user.role_set")

	if err := service.SetRole(ctx, carol, identity(bob), access.RoleOperator); err != nil {
		t.Fatalf("grant bob operator again: %v", err)
	}
	after := mustUserRow(t, service, identity(bob))
	if after.GrantedBy != before.GrantedBy || after.GrantedAt != before.GrantedAt ||
		after.Role != before.Role {
		t.Errorf("after the same grant, bob = %+v; want %+v", after, before)
	}
	if got := auditActions(t, service, "user.role_set"); got != audited {
		t.Errorf("role_set events = %d after the same grant, want %d", got, audited)
	}

	if err := service.SetRole(ctx, carol, identity(bob), access.RoleViewer); err != nil {
		t.Fatalf("lower bob to viewer: %v", err)
	}
	changed := mustUserRow(t, service, identity(bob))
	if changed.GrantedBy.String != carol.Actor() || changed.Role.String != "viewer" {
		t.Errorf("after lowering, bob = %+v; want viewer granted by carol", changed)
	}
	if got := auditActions(t, service, "user.role_set"); got != audited+1 {
		t.Errorf("role_set events = %d after a real change, want %d", got, audited+1)
	}

	// An empty name is filled in at the first sign-in, not by a repeated grant.
	dave := access.Identity{Issuer: "https://idp.example.test", Subject: "dave"}
	if err := service.SetRole(ctx, carol, dave, access.RoleViewer); err != nil {
		t.Fatalf("grant dave viewer: %v", err)
	}
	dave.Name = "Dave"
	if err := service.SetRole(ctx, carol, dave, access.RoleViewer); err != nil {
		t.Fatalf("grant dave viewer again: %v", err)
	}
	if row := mustUserRow(t, service, dave); row.Name != "" {
		t.Errorf("after the same grant with a name, dave's name = %q; want it empty", row.Name)
	}
}

func mustUserRow(t *testing.T, service *access.Service, who access.Identity) db.ListUsersRow {
	t.Helper()
	row, found := userRow(t, service, who)
	if !found {
		t.Fatalf("%s is not listed", who.Subject)
	}
	return row
}
