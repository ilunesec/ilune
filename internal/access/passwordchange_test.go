package access_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/dexadmin"
)

const idToken = "carol-id-token"

// presentIssuedAt signs carol in with an ID token issued at the given time.
func presentIssuedAt(
	service *access.Service, carol access.Principal, at time.Time,
) (access.Principal, error) {
	service.Verifier = fixedVerifier{raw: idToken, identity: access.Identity{
		Issuer: carol.Issuer, Subject: carol.Subject, Name: carol.Name, IssuedAt: at,
	}}
	return authenticate(service, idToken)
}

// assertRefused checks that the token is refused like any bad one, so that the
// answer says nothing about why.
func assertRefused(t *testing.T, service *access.Service, carol access.Principal, at time.Time) {
	t.Helper()
	got, err := presentIssuedAt(service, carol, at)
	if err == nil || err.Error() != access.ErrUnauthenticated.Error() {
		t.Errorf("a token issued at %v: %+v, %v; want only ErrUnauthenticated", at, got, err)
	}
}

// signedInToday returns a token time from before any change, after checking
// that the token works. Ilune then has seen the person a moment ago.
func signedInToday(t *testing.T, service *access.Service, carol access.Principal) time.Time {
	t.Helper()
	before := time.Now().Add(-time.Hour)
	if _, err := presentIssuedAt(service, carol, before); err != nil {
		t.Fatalf("sign in before the change: %v", err)
	}
	return before
}

func TestAPasswordChangeRefusesEarlierTokens(t *testing.T) {
	ctx := context.Background()
	changes := map[string]func(*access.Service, access.Principal, access.Principal, string) error{
		"an administrator's reset": func(
			s *access.Service, alice, carol access.Principal, _ string,
		) error {
			_, err := s.ResetLocalPassword(ctx, alice,
				access.Identity{Issuer: carol.Issuer, Subject: carol.Subject})
			return err
		},
		"one's own change": func(s *access.Service, _, carol access.Principal, current string) error {
			return s.ChangeOwnPassword(ctx, carol, current, strings.Repeat("n", 15))
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			service, carol, _, password := localPerson(t)
			alice := user(service.Workspace, "alice")
			alice.Role = access.RoleAdministrator
			before := signedInToday(t, service, carol)
			if err := change(service, alice, carol, password); err != nil {
				t.Fatal(err)
			}
			assertRefused(t, service, carol, before)
			assertRefused(t, service, carol, time.Time{})
			// A token's time has whole seconds, so one from the second of the
			// change is accepted.
			if _, err := presentIssuedAt(service, carol, time.Now().Truncate(time.Second)); err != nil {
				t.Errorf("a token issued right after the change: %v", err)
			}
		})
	}
}

// Dex may then give an open page a new token, but the old one must not work.
func TestAChangeWithSessionsKeptStillRefusesEarlierTokens(t *testing.T) {
	service, carol, accounts, password := localPerson(t)
	before := signedInToday(t, service, carol)
	accounts.setErr = dexadmin.ErrPasswordSessionsKept
	err := service.ChangeOwnPassword(context.Background(), carol, password, strings.Repeat("n", 15))
	if !errors.Is(err, dexadmin.ErrPasswordSessionsKept) {
		t.Fatalf("error = %v, want ErrPasswordSessionsKept", err)
	}
	assertRefused(t, service, carol, before)
}

func TestEnablingAnAccountDoesNotBringAnOldPageBack(t *testing.T) {
	service, carol, _, _ := localPerson(t)
	ctx := context.Background()
	alice := user(service.Workspace, "alice")
	alice.Role = access.RoleAdministrator
	identity := access.Identity{Issuer: carol.Issuer, Subject: carol.Subject}
	before := signedInToday(t, service, carol)
	if err := service.DisableLocalAccount(ctx, alice, identity); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResetLocalPassword(ctx, alice, identity); err != nil {
		t.Fatal(err)
	}
	if err := service.SetRole(ctx, alice, identity, access.RoleViewer); err != nil {
		t.Fatal(err)
	}
	assertRefused(t, service, carol, before)
}

func TestAnUnrecordedOwnChangeSaysOpenPagesMayStillWork(t *testing.T) {
	service, carol, accounts, password := localPerson(t)
	accounts.afterSet = service.Store.Close
	err := service.ChangeOwnPassword(context.Background(), carol, password, strings.Repeat("n", 15))
	if !errors.Is(err, access.ErrChangeNotRecorded) ||
		!strings.Contains(access.ErrChangeNotRecorded.Error(), "open pages may still work") {
		t.Errorf("error = %v; want ErrChangeNotRecorded", err)
	}
}
