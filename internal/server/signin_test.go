package server_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/internal/signin"
	"github.com/ilunesec/ilune/internal/store/db"
)

// providerSecret is a sentinel: it must reach Dex and never leave the API.
const providerSecret = "SENTINEL-provider-secret-8f1e"

// dexConnectors keeps connectors in memory, as Dex's storage would.
type dexConnectors struct {
	connectors   []dexadmin.Connector
	keepSessions bool
	// listErr, if set, makes listing the connectors fail.
	listErr error
	// hang makes reading the connectors wait until the caller gives up.
	hang bool
	// lists counts the reads of the connectors.
	lists int
}

func (d *dexConnectors) Connectors(ctx context.Context) ([]dexadmin.Connector, error) {
	d.lists++
	if d.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if d.listErr != nil {
		return nil, d.listErr
	}
	return append([]dexadmin.Connector(nil), d.connectors...), nil
}

func (d *dexConnectors) CreateConnector(_ context.Context, c dexadmin.Connector) error {
	d.connectors = append(d.connectors, c)
	return nil
}

func (d *dexConnectors) UpdateConnector(_ context.Context, c dexadmin.Connector) error {
	for i := range d.connectors {
		if d.connectors[i].ID == c.ID {
			c.Type = d.connectors[i].Type
			d.connectors[i] = c
			return nil
		}
	}
	return dexadmin.ErrConnectorNotFound
}

func (d *dexConnectors) DeleteConnector(_ context.Context, id string) error {
	for i := range d.connectors {
		if d.connectors[i].ID == id {
			d.connectors = append(d.connectors[:i], d.connectors[i+1:]...)
			if d.keepSessions {
				return errors.Join(dexadmin.ErrSessionsKept, errors.New("flag off"))
			}
			return nil
		}
	}
	return dexadmin.ErrConnectorNotFound
}

// dexSubject is the subject Dex gives a person who signed in through connector.
func dexSubject(userID, connector string) string {
	var message []byte
	message = protowire.AppendTag(message, 1, protowire.BytesType)
	message = protowire.AppendString(message, userID)
	message = protowire.AppendTag(message, 2, protowire.BytesType)
	message = protowire.AppendString(message, connector)
	return base64.RawURLEncoding.EncodeToString(message)
}

// newSignInFixture is the API with Alice as administrator and Dex holding only
// local accounts. Dex's issuer is the test provider's, so Alice's colleagues
// granted roles with Dex subjects count as its people.
func newSignInFixture(t *testing.T) (*fixture, *dexConnectors) {
	t.Helper()
	f := newFixture(t)
	verifier := fakeVerifier{}
	for token, identity := range users {
		verifier[token] = identity
	}
	f.access.Verifier = verifier
	dex := &dexConnectors{connectors: []dexadmin.Connector{{
		ID: "local", Type: "local",
		Name: "Email",
	}}}
	f.handler = mustNew(t, server.Config{
		Database: f.access.Store, Access: f.access,
		SignIn: &signin.Service{Dex: dex, Issuer: alice.Issuer},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	f.becomeAdmin()
	return f, dex
}

const providersPath = "/api/v1/sign-in/providers"

func entraProvider() map[string]any {
	return map[string]any{
		"type": "entra", "name": "Contoso staff", "client_id": "0f3c-app",
		"client_secret": providerSecret, "tenant_id": "contoso.onmicrosoft.com",
	}
}

// An administrator adds, lists, renames and removes a provider. The secret
// reaches Dex but no answer or audit event, and people are counted by the
// provider their subject names.
func TestSignInProviderLifecycle(t *testing.T) {
	f, dex := newSignInFixture(t)
	var answers []string

	created := f.expect(http.StatusCreated, http.MethodPost, providersPath, aliceToken,
		entraProvider())
	answers = append(answers, created.raw)
	id, _ := created.body["id"].(string)
	if !strings.HasPrefix(id, "ilune-entra-") || created.body["has_secret"] != true ||
		created.body["tenant_id"] != "contoso.onmicrosoft.com" {
		t.Errorf("created = %s", created.raw)
	}
	if !strings.Contains(string(dex.connectors[1].Config), providerSecret) {
		t.Fatal("the secret did not reach Dex")
	}

	f.signInAs(access.Identity{Issuer: alice.Issuer, Subject: dexSubject("u1", id)})
	f.signInAs(access.Identity{Issuer: alice.Issuer, Subject: dexSubject("u2", id)})
	f.signInAs(access.Identity{Issuer: alice.Issuer, Subject: dexSubject("u3", "local")})
	// A role granted ahead of a first sign-in is not someone who signed in.
	f.setRole(access.Identity{Issuer: alice.Issuer, Subject: dexSubject("u4", id)},
		access.RoleViewer)
	listed := f.expect(http.StatusOK, http.MethodGet, providersPath, aliceToken, nil)
	answers = append(answers, listed.raw)
	if listed.body["managed"] != true || listed.body["redirect_uri"] != alice.Issuer+"/callback" {
		t.Errorf("list = %s", listed.raw)
	}
	people := map[string]any{}
	for _, item := range listed.body["providers"].([]any) {
		provider := item.(map[string]any)
		people[provider["id"].(string)] = provider["people"]
	}
	if people[id] != float64(2) || people["local"] != float64(1) {
		t.Errorf("people = %v, want 2 through %s and 1 local", people, id)
	}

	rename := entraProvider()
	delete(rename, "client_secret")
	rename["name"] = "Contoso"
	updated := f.expect(http.StatusOK, http.MethodPut, providersPath+"/"+id, aliceToken, rename)
	answers = append(answers, updated.raw)
	if updated.body["people"] != float64(2) {
		t.Errorf("the changed provider counts %v people, want 2", updated.body["people"])
	}
	if updated.body["name"] != "Contoso" || updated.body["has_secret"] != true ||
		!strings.Contains(string(dex.connectors[1].Config), providerSecret) {
		t.Errorf("after a rename the provider is %s and Dex holds %s", updated.raw,
			dex.connectors[1].Config)
	}

	f.expect(http.StatusNoContent, http.MethodDelete, providersPath+"/"+id, aliceToken, nil)
	if len(dex.connectors) != 1 {
		t.Errorf("Dex still holds %+v", dex.connectors)
	}

	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	answers = append(answers, audit.raw)
	for _, action := range []string{
		"signin.provider.created", "signin.provider.updated",
		"signin.provider.deleted",
	} {
		if !strings.Contains(audit.raw, action) {
			t.Errorf("no %s event: %s", action, audit.raw)
		}
	}
	for _, answer := range answers {
		if strings.Contains(answer, providerSecret) {
			t.Errorf("an answer holds the secret: %s", answer)
		}
	}
}

// A refused change never echoes the secret either.
func TestSignInProviderRefusals(t *testing.T) {
	f, _ := newSignInFixture(t)
	bad := entraProvider()
	bad["tenant_id"] = "common"
	refused := f.expect(http.StatusBadRequest, http.MethodPost, providersPath, aliceToken, bad)
	if !strings.Contains(refused.raw, "any Microsoft account") ||
		strings.Contains(refused.raw, providerSecret) {
		t.Errorf("refusal = %s", refused.raw)
	}
	f.expect(http.StatusNotFound, http.MethodPut, providersPath+"/ilune-entra-missing",
		aliceToken, entraProvider())
	f.expect(http.StatusNotFound, http.MethodDelete, providersPath+"/ilune-entra-missing",
		aliceToken, nil)
	f.expect(http.StatusConflict, http.MethodPut, providersPath+"/local", aliceToken,
		entraProvider())
	f.expect(http.StatusConflict, http.MethodDelete, providersPath+"/local", aliceToken, nil)

	f.setRole(bob, access.RoleOperator)
	f.expect(http.StatusForbidden, http.MethodGet, providersPath, bobToken, nil)
	f.expect(http.StatusForbidden, http.MethodPost, providersPath, bobToken, entraProvider())
}

// When Dex keeps a removed provider's sessions, the removal still succeeds
// and its audit event says so.
func TestDeletingAProviderWhoseSessionsAreKept(t *testing.T) {
	f, dex := newSignInFixture(t)
	created := f.expect(http.StatusCreated, http.MethodPost, providersPath, aliceToken,
		entraProvider())
	dex.keepSessions = true
	id, _ := created.body["id"].(string)
	f.expect(http.StatusNoContent, http.MethodDelete, providersPath+"/"+id, aliceToken, nil)
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if !strings.Contains(audit.raw, `"sessions_ended":false`) {
		t.Errorf("the deletion's audit event does not say the sessions were kept: %s", audit.raw)
	}
}

// Without the bundled Dex, sign-in is managed outside Ilune.
func TestSignInManagedOutsideIlune(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	listed := f.expect(http.StatusOK, http.MethodGet, providersPath, aliceToken, nil)
	if listed.body["managed"] != false || len(listed.body["providers"].([]any)) != 0 {
		t.Errorf("list = %s, want unmanaged and empty", listed.raw)
	}
	f.expect(http.StatusConflict, http.MethodPost, providersPath, aliceToken, entraProvider())
}

// signInAs makes a request as identity, which records them as signed in.
func (f *fixture) signInAs(identity access.Identity) {
	f.t.Helper()
	token := "token-" + identity.Subject
	verifier, _ := f.access.Verifier.(fakeVerifier)
	verifier[token] = identity
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil)
}

// noAccounts stands in for the bundled provider's local accounts where only
// whether they are configured matters.
type noAccounts struct{ access.LocalAccounts }

// /me says whether a person signs in with a local account, or with which single
// sign-on provider. If the providers cannot be read, /me leaves out the
// provider's name but still answers.
func TestMeSaysHowThePersonSignsIn(t *testing.T) {
	f, dex := newSignInFixture(t)
	f.access.Accounts, f.access.AccountsIssuer = noAccounts{}, alice.Issuer
	created := f.expect(http.StatusCreated, http.MethodPost, providersPath, aliceToken,
		entraProvider())
	entraID, _ := created.body["id"].(string)
	verifier, _ := f.access.Verifier.(fakeVerifier)
	people := map[string]string{
		"local-token": dexSubject("u-local", "local"),
		"sso-token":   dexSubject("u-sso", entraID),
		"gone-token":  dexSubject("u-gone", "ilune-github-removed"),
	}
	for token, subject := range people {
		verifier[token] = access.Identity{Issuer: alice.Issuer, Subject: subject, Name: token}
	}
	// Another provider's subject that happens to read like the bundled one's.
	verifier["other-token"] = access.Identity{
		Issuer: "https://other.example.test", Subject: dexSubject("u-other", entraID),
	}
	checks := []struct {
		name, token string
		local       any
		provider    string
	}{
		{"local account", "local-token", true, "<nil>"},
		{"single sign-on", "sso-token", false, "map[id:" + entraID + " name:Contoso staff]"},
		{"removed provider", "gone-token", false, "map[id:ilune-github-removed]"},
		{"bundled issuer, subject Dex did not issue", aliceToken, false, "<nil>"},
		{"another provider, Dex-shaped subject", "other-token", false, "<nil>"},
	}
	for _, check := range checks {
		me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", check.token, nil).body
		if me["local"] != check.local || fmt.Sprint(me["sign_in_provider"]) != check.provider {
			t.Errorf("%s: local %v, provider %v; want %v, %s", check.name, me["local"],
				me["sign_in_provider"], check.local, check.provider)
		}
	}
	reads := dex.lists
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", "sso-token", nil)
	if dex.lists != reads {
		t.Errorf("a second /me read the providers again: %d reads, want %d", dex.lists, reads)
	}
	// A provider renamed through Ilune shows its new name at once.
	renamed := entraProvider()
	renamed["name"] = "Contoso employees"
	delete(renamed, "client_secret")
	f.expect(http.StatusOK, http.MethodPut, providersPath+"/"+entraID, aliceToken, renamed)
	me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", "sso-token", nil).body
	if fmt.Sprint(me["sign_in_provider"]) != "map[id:"+entraID+" name:Contoso employees]" {
		t.Errorf("after a rename: provider = %v, want the new name", me["sign_in_provider"])
	}
	token := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
		map[string]any{"name": "me check"}).body["token"].(string)
	me = f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil).body
	if _, has := me["local"]; has || me["sign_in_provider"] != nil {
		t.Errorf("API token /me = %v, want no sign-in facts", me)
	}
}

// When Dex fails or does not answer, /me gives the provider's ID alone within
// the time limit, and does not ask Dex again on the next call.
func TestMeWhenTheProvidersCannotBeRead(t *testing.T) {
	for name, broken := range map[string]func(*dexConnectors){
		"failing": func(d *dexConnectors) { d.listErr = errors.New("dex is down") },
		"hanging": func(d *dexConnectors) { d.hang = true },
	} {
		t.Run(name, func(t *testing.T) {
			f, dex := newSignInFixture(t)
			dex.connectors = append(dex.connectors, dexadmin.Connector{
				ID: "ilune-entra-x", Type: "microsoft", Name: "Contoso staff",
			})
			verifier, _ := f.access.Verifier.(fakeVerifier)
			verifier["sso-token"] = access.Identity{
				Issuer: alice.Issuer, Subject: dexSubject("u-sso", "ilune-entra-x"), Name: "Sam",
			}
			broken(dex)
			for range 2 {
				me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", "sso-token", nil).body
				if fmt.Sprint(me["sign_in_provider"]) != "map[id:ilune-entra-x]" {
					t.Errorf("provider = %v, want the ID alone", me["sign_in_provider"])
				}
			}
			if dex.lists != 1 {
				t.Errorf("Dex was asked %d times, want once", dex.lists)
			}
		})
	}
}

// enrollingAccounts is a fake of Dex's local accounts. A lock always works. It
// returns the given one-time code enrolments, or fails with err.
type enrollingAccounts struct {
	access.LocalAccounts
	enrolled map[string]time.Time
	err      error
	calls    int
}

func (a *enrollingAccounts) Lock(context.Context, string) error { return nil }

func (a *enrollingAccounts) MFAEnrolments(context.Context) (map[string]time.Time, error) {
	a.calls++
	return a.enrolled, a.err
}

func usersByName(f *fixture) map[string]map[string]any {
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/users", aliceToken, nil)
	byName := map[string]map[string]any{}
	for _, entry := range listed.list {
		user, _ := entry.(map[string]any)
		byName[fmt.Sprint(user["name"])] = user
	}
	return byName
}

// The user list shows a local account's one-time code status, or nothing if Dex
// cannot say. It shows the provider of a single sign-on person, and who
// disabled a disabled account.
func TestUserListSaysHowPeopleSignIn(t *testing.T) {
	f, _ := newSignInFixture(t)
	enrolledAt := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	accounts := &enrollingAccounts{enrolled: map[string]time.Time{"u-mfa": enrolledAt}}
	f.access.Accounts, f.access.AccountsIssuer = accounts, alice.Issuer
	entraID, _ := f.expect(http.StatusCreated, http.MethodPost, providersPath, aliceToken,
		entraProvider()).body["id"].(string)
	verifier, _ := f.access.Verifier.(fakeVerifier)
	for name, subject := range map[string]string{
		"Mia":  dexSubject("u-mfa", "local"),
		"Noor": dexSubject("u-none", "local"),
		"Sam":  dexSubject("u-sso", entraID),
	} {
		verifier[name] = access.Identity{Issuer: alice.Issuer, Subject: subject, Name: name}
		f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", name, nil)
	}
	f.expect(http.StatusNoContent, http.MethodPost, "/api/v1/users/disable?issuer="+
		url.QueryEscape(alice.Issuer)+"&subject="+url.QueryEscape(dexSubject("u-none", "local")),
		aliceToken, nil)
	// A later event about someone else must not change who disabled this
	// person.
	err := f.access.Store.InWorkspace(context.Background(), f.access.Workspace,
		func(q *db.Queries) error {
			return access.Record(context.Background(), q,
				access.Principal{
					Kind: access.KindSystem, Name: "other", Workspace: f.access.Workspace,
				}, access.Event{
					Action: "user.disabled", Target: alice.Issuer + "#someone-else",
					Outcome: access.OutcomeSucceeded,
				})
		})
	if err != nil {
		t.Fatalf("record another disabling: %v", err)
	}

	users := usersByName(f)
	mia, noor, sam := users["Mia"], users["Noor"], users["Sam"]
	if mia["mfa_enrolled"] != true || mia["mfa_enrolled_at"] != "2026-11-03T09:00:00Z" ||
		mia["sign_in_provider"] != nil {
		t.Errorf("Mia = %v, want a local account with a code set up on 3 Nov", mia)
	}
	disabledBy, _ := noor["disabled_by"].(map[string]any)
	if noor["mfa_enrolled"] != false || noor["mfa_enrolled_at"] != nil ||
		disabledBy["actor"] != "user:"+alice.Issuer+"#"+alice.Subject || disabledBy["name"] != "Alice" {
		t.Errorf("Noor = %v, want no code set up, disabled by Alice", noor)
	}
	if fmt.Sprint(sam["sign_in_provider"]) != "map[id:"+entraID+" name:Contoso staff]" ||
		sam["mfa_enrolled"] != nil || sam["disabled_by"] != nil {
		t.Errorf("Sam = %v, want the Entra provider and no code facts", sam)
	}
	if accounts.calls != 1 {
		t.Errorf("Dex was asked for enrolments %d times, want once for the list", accounts.calls)
	}

	accounts.err = errors.New("dex is down")
	for name, user := range usersByName(f) {
		if _, has := user["mfa_enrolled"]; has {
			t.Errorf("%s with Dex down = %v, want the code facts left out", name, user)
		}
	}
}

// A user list with no local account asks Dex nothing about one-time codes.
func TestUserListWithoutLocalAccountsAsksDexNothing(t *testing.T) {
	f, _ := newSignInFixture(t)
	accounts := &enrollingAccounts{}
	f.access.Accounts, f.access.AccountsIssuer = accounts, alice.Issuer
	if users := usersByName(f); len(users) == 0 || accounts.calls != 0 {
		t.Errorf("listed %d people with %d Dex calls, want people and none", len(users),
			accounts.calls)
	}
}

// The sign-in providers answer says whether local accounts must give a
// one-time code, as the server is configured.
func TestSignInProvidersSayWhetherACodeIsRequired(t *testing.T) {
	for _, required := range []bool{false, true} {
		f, dex := newSignInFixture(t)
		f.handler = mustNew(t, server.Config{
			Database: f.access.Store, Access: f.access, RequireTOTP: required,
			SignIn: &signin.Service{Dex: dex, Issuer: alice.Issuer},
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		got := f.expect(http.StatusOK, http.MethodGet, providersPath, aliceToken, nil).body
		if got["totp_required"] != required {
			t.Errorf("RequireTOTP %v: totp_required = %v", required, got["totp_required"])
		}
	}
}

// staleOf maps each listed provider to the stale redirect URI the list gives
// it, or to nil when it gives none.
func staleOf(t *testing.T, listed response) map[string]any {
	t.Helper()
	stale := map[string]any{}
	for _, item := range listed.body["providers"].([]any) {
		provider := item.(map[string]any)
		stale[provider["id"].(string)] = provider["stale_redirect_uri"]
	}
	return stale
}

// A provider that was saved before the address changed shows the old redirect
// URI until it is saved again. No response has its secret.
func TestSignInProviderSavedUnderAnotherIssuer(t *testing.T) {
	f, dex := newSignInFixture(t)
	oldCallback := alice.Issuer + "/callback"
	created := f.expect(http.StatusCreated, http.MethodPost, providersPath, aliceToken,
		entraProvider())
	id, _ := created.body["id"].(string)
	moved := "https://ilune.moved.example.test/dex"
	f.handler = mustNew(t, server.Config{
		Database: f.access.Store, Access: f.access,
		SignIn: &signin.Service{Dex: dex, Issuer: moved},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	current := map[string]any{
		"type": "oidc", "name": "Okta", "client_id": "0oa1", "client_secret": providerSecret,
		"issuer": "https://acme.okta.com",
	}
	added := f.expect(http.StatusCreated, http.MethodPost, providersPath, aliceToken, current)
	addedID, _ := added.body["id"].(string)

	listed := f.expect(http.StatusOK, http.MethodGet, providersPath, aliceToken, nil)
	answers := []string{created.raw, added.raw, listed.raw}
	stale := staleOf(t, listed)
	if listed.body["redirect_uri"] != moved+"/callback" || stale[id] != oldCallback ||
		stale[addedID] != nil || stale["local"] != nil {
		t.Errorf("after the move, list = %s; want only %s marked with %s", listed.raw, id,
			oldCallback)
	}

	resave := entraProvider()
	delete(resave, "client_secret")
	saved := f.expect(http.StatusOK, http.MethodPut, providersPath+"/"+id, aliceToken, resave)
	again := f.expect(http.StatusOK, http.MethodGet, providersPath, aliceToken, nil)
	answers = append(answers, saved.raw, again.raw)
	if _, marked := saved.body["stale_redirect_uri"]; marked || staleOf(t, again)[id] != nil {
		t.Errorf("after saving again: saved %s, list %s; want no stale_redirect_uri",
			saved.raw, again.raw)
	}
	for _, answer := range answers {
		if strings.Contains(answer, providerSecret) {
			t.Errorf("an answer holds the secret: %s", answer)
		}
	}
}
