package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/internal/store"
)

const (
	allowedOrigin = "https://ui.example.test"
	aliceToken    = "alice-token"
	bobToken      = "bob-token"
	carolToken    = "carol-token"
	daveToken     = "dave-token"
)

// fakeVerifier accepts the tokens it was given, standing in for the OIDC provider.
type fakeVerifier map[string]access.Identity

func (f fakeVerifier) Verify(_ context.Context, raw string) (access.Identity, error) {
	identity, ok := f[raw]
	if !ok {
		return access.Identity{}, errors.New("unknown token")
	}
	return identity, nil
}

var (
	alice = access.Identity{Issuer: "https://idp.example.test", Subject: "alice", Name: "Alice"}
	bob   = access.Identity{Issuer: "https://idp.example.test", Subject: "bob", Name: "Bob"}
	carol = access.Identity{Issuer: "https://idp.example.test", Subject: "carol", Name: "Carol"}
	dave  = access.Identity{Issuer: "https://idp.example.test", Subject: "dave", Name: "Dave"}
	users = fakeVerifier{aliceToken: alice, bobToken: bob, carolToken: carol, daveToken: dave}
)

type fixture struct {
	t         *testing.T
	handler   http.Handler
	access    *access.Service
	bootstrap string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run the API tests; CI always sets it")
	}
	ctx := context.Background()
	database, err := store.Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	workspace, err := database.EnsureWorkspace(ctx, "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	service := &access.Service{Store: database, Verifier: users, Workspace: workspace}
	bootstrap, err := service.IssueBootstrapToken(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return &fixture{
		t: t, access: service, bootstrap: bootstrap,
		handler: mustNew(t, server.Config{
			Database: database, Access: service, AllowedOrigins: []string{allowedOrigin},
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}),
	}
}

// mustNew builds the control plane's handler, failing the test if it cannot.
func mustNew(t *testing.T, config server.Config) http.Handler {
	t.Helper()
	handler, err := server.New(config)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

type response struct {
	status int
	header http.Header
	body   map[string]any
	list   []any
	raw    string
}

// uploadRecorder accepts an upload's longer deadlines, like a real connection.
// A plain recorder refuses them, and the upload would get 500.
type uploadRecorder struct{ *httptest.ResponseRecorder }

func newUploadRecorder() uploadRecorder { return uploadRecorder{httptest.NewRecorder()} }

func (uploadRecorder) SetReadDeadline(time.Time) error  { return nil }
func (uploadRecorder) SetWriteDeadline(time.Time) error { return nil }

func (f *fixture) call(method, path, token string, body any) response {
	f.t.Helper()
	var payload io.Reader = http.NoBody
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			f.t.Fatalf("encode body: %v", err)
		}
		payload = bytes.NewReader(data)
	}
	request := httptest.NewRequestWithContext(context.Background(), method, path, payload)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	res := response{status: recorder.Code, header: recorder.Header(), raw: recorder.Body.String()}
	_ = json.Unmarshal(recorder.Body.Bytes(), &res.body)
	_ = json.Unmarshal(recorder.Body.Bytes(), &res.list)
	return res
}

// expect makes a call and fails the test unless it returns the given status.
func (f *fixture) expect(status int, method, path, token string, body any) response {
	f.t.Helper()
	res := f.call(method, path, token, body)
	if res.status != status {
		f.t.Errorf("%s %s = %d, want %d: %s", method, path, res.status, status, res.raw)
	}
	return res
}

// becomeAdmin makes Alice the first administrator.
func (f *fixture) becomeAdmin() {
	f.t.Helper()
	claim := map[string]string{"token": f.bootstrap}
	f.expect(http.StatusNoContent, http.MethodPost, "/api/v1/bootstrap/claim", aliceToken, claim)
}

// rolePath is where a person's role is removed.
func rolePath(identity access.Identity) string {
	query := url.Values{"issuer": {identity.Issuer}, "subject": {identity.Subject}}
	return "/api/v1/users/role?" + query.Encode()
}

// setRole grants a person a role as Alice, who must be an administrator.
func (f *fixture) setRole(identity access.Identity, role access.Role) {
	f.t.Helper()
	body := map[string]string{
		"issuer": identity.Issuer, "subject": identity.Subject, "role": string(role),
	}
	f.expect(http.StatusNoContent, http.MethodPut, "/api/v1/users/role", aliceToken, body)
}

func TestHealthReadinessAndContractNeedNoToken(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		f.expect(http.StatusOK, http.MethodGet, path, "", nil)
	}
	contract := f.expect(http.StatusOK, http.MethodGet, "/api/v1/openapi.yaml", "", nil)
	if !strings.Contains(contract.raw, "openapi: 3") {
		t.Error("the contract was not served")
	}
	if got := contract.header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func TestEveryOtherAPICallNeedsAToken(t *testing.T) {
	f := newFixture(t)
	for _, token := range []string{
		"", "forged-token", f.bootstrap, "ilune_" + strings.Repeat("0", 32) + "_secret",
	} {
		res := f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/me", token, nil)
		if res.header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("error content type = %q", res.header.Get("Content-Type"))
		}
	}
	f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/tokens", "", nil)
}

func TestBootstrapClaim(t *testing.T) {
	f := newFixture(t)
	me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", aliceToken, nil)
	if _, ok := me.body["role"]; ok || me.body["bootstrap_open"] != true {
		t.Fatalf("before claiming, me = %v; want no role and the bootstrap open", me.body)
	}
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/tokens", aliceToken, nil)
	wrong := map[string]string{"token": "wrong-" + f.bootstrap}
	f.expect(http.StatusForbidden, http.MethodPost, "/api/v1/bootstrap/claim", aliceToken, wrong)

	f.becomeAdmin()
	me = f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", aliceToken, nil)
	if _, open := me.body["bootstrap_open"]; me.body["role"] != "administrator" || open {
		t.Errorf("after claiming, me = %v", me.body)
	}
	// Someone who signs in later is pending, and is not offered the claim.
	pending := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", bobToken, nil)
	if _, open := pending.body["bootstrap_open"]; open {
		t.Errorf("a pending person after the claim sees bootstrap_open: %v", pending.body)
	}
	again := map[string]string{"token": f.bootstrap}
	f.expect(http.StatusForbidden, http.MethodPost, "/api/v1/bootstrap/claim", bobToken, again)
	token, err := f.access.IssueBootstrapToken(context.Background())
	if err != nil || token != "" {
		t.Errorf("with an administrator, a bootstrap token %q was issued (%v)", token, err)
	}
}

func TestAPITokens(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	request := map[string]any{"name": "ci", "expires_in_days": 30}
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken, request)
	token, _ := created.body["token"].(string)
	id, _ := created.body["id"].(string)

	me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil)
	if me.body["kind"] != "api_token" {
		t.Errorf("me with the new token = %v", me.body)
	}
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/tokens", token, nil)
	if len(listed.list) != 1 || strings.Contains(listed.raw, token) {
		t.Errorf("list = %s; want one token and never its value", listed.raw)
	}

	// A token acts for its creator but cannot mint another, even with a valid request.
	f.expect(http.StatusForbidden, http.MethodPost, "/api/v1/tokens", token, request)

	f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/tokens/"+id, aliceToken, nil)
	f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/me", token, nil)
	f.expect(http.StatusNotFound, http.MethodDelete, "/api/v1/tokens/"+id, aliceToken, nil)
}

func TestATokenOnlyWorksInItsWorkspace(t *testing.T) {
	f, other := newFixture(t), newFixture(t)
	f.becomeAdmin()
	request := map[string]any{"name": "ci"}
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken, request)
	token, _ := created.body["token"].(string)
	// Rewriting the token's workspace prefix must not reach another workspace.
	workspacePart := strings.Split(token, "_")[1]
	otherWorkspace := strings.ReplaceAll(other.access.Workspace.String(), "-", "")
	forged := strings.Replace(token, workspacePart, otherWorkspace, 1)
	other.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/me", forged, nil)
}

func TestTokenValidation(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	for _, body := range []any{
		map[string]any{"name": ""},
		map[string]any{"name": "x", "expires_in_days": 91},
		map[string]any{"name": "x", "expires_in_days": 0},
		map[string]any{"name": strings.Repeat("x", 201)},
		"not an object",
	} {
		f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/tokens", aliceToken, body)
	}
}

func TestUsersAndRoles(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", bobToken, nil)
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/users", aliceToken, nil)
	first, _ := listed.list[0].(map[string]any)
	if len(listed.list) != 2 || first["subject"] != "bob" || first["role"] != nil {
		t.Fatalf("users = %s; want bob first, pending", listed.raw)
	}

	f.setRole(bob, access.RoleOperator)
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/tokens", bobToken, nil)
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/users", bobToken, nil)
	me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", bobToken, nil)
	if me.body["role"] != "operator" {
		t.Errorf("bob's me = %v, want operator", me.body)
	}

	for _, body := range []any{
		map[string]string{"issuer": bob.Issuer, "subject": bob.Subject, "role": "root"},
		map[string]string{"issuer": bob.Issuer, "role": "viewer"},
		map[string]string{"issuer": alice.Issuer, "subject": alice.Subject, "role": "viewer"},
		map[string]string{
			"issuer": bob.Issuer, "subject": bob.Subject, "role": "viewer",
			"name": strings.Repeat("x", 201),
		},
	} {
		f.expect(http.StatusBadRequest, http.MethodPut, "/api/v1/users/role", aliceToken, body)
	}
	f.expect(http.StatusBadRequest, http.MethodDelete, rolePath(alice), aliceToken, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, rolePath(bob), aliceToken, nil)
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/tokens", bobToken, nil)
	f.expect(http.StatusNotFound, http.MethodDelete, rolePath(bob), aliceToken, nil)
}

func TestRemovingARoleStopsTheTokens(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.setRole(bob, access.RoleOperator)
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", bobToken,
		map[string]any{"name": "ci"})
	token, _ := created.body["token"].(string)
	if created.body["role"] != "operator" {
		t.Errorf("created token = %v, want role operator", created.body)
	}
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/runs", token, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, rolePath(bob), aliceToken, nil)
	f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/runs", token, nil)
}

// A refusal comes before the body is read, so a malformed body from someone
// who may not call the operation is refused and audited, not a bad request.
func TestRefusalPrecedesBodyDecoding(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPut,
		"/api/v1/users/role", strings.NewReader(`{"issuer":`))
	request.Header.Set("Authorization", "Bearer "+bobToken)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("malformed body from a non-administrator = %d, want 403: %s",
			recorder.Code, recorder.Body)
	}
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if !strings.Contains(audit.raw, `"target":"SetUserRole"`) {
		t.Errorf("no access.denied event for SetUserRole: %s", audit.raw)
	}
}

// before_id is an event ID, and the first one is 1.
func TestAuditBeforeIDMustBeAnEventID(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	for _, value := range []string{"0", "-1"} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/audit?before_id="+value,
			aliceToken, nil)
	}
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit?before_id=1", aliceToken, nil)
}

func TestAuditLog(t *testing.T) {
	f := newFixture(t)
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/tokens", bobToken, nil)
	f.becomeAdmin()
	for range 3 {
		f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
			map[string]any{"name": "t"})
	}

	page := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit?limit=2", aliceToken, nil)
	events, _ := page.body["events"].([]any)
	if len(events) != 2 || page.body["next_before_id"] == nil {
		t.Fatalf("first page = %s", page.raw)
	}
	all := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	var actions []string
	for _, event := range all.body["events"].([]any) {
		e := event.(map[string]any)
		actions = append(actions, e["action"].(string)+":"+e["outcome"].(string))
	}
	joined := strings.Join(actions, " ")
	for _, want := range []string{
		"access.denied:denied", "bootstrap.claimed:succeeded", "api_token.created:succeeded",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit log %q is missing %s", joined, want)
		}
	}
	if strings.Contains(all.raw, "ilune_") {
		t.Error("the audit log contains a token value")
	}
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/audit?limit=501", aliceToken, nil)
}

func TestCrossOriginRequests(t *testing.T) {
	f := newFixture(t)
	preflight := func(origin string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(context.Background(), http.MethodOptions,
			"/api/v1/me", nil)
		request.Header.Set("Origin", origin)
		request.Header.Set("Access-Control-Request-Method", http.MethodGet)
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, request)
		return recorder
	}
	allowed := preflight(allowedOrigin)
	methods := allowed.Header().Get("Access-Control-Allow-Methods")
	for _, operation := range contractOperations(t) {
		if !strings.Contains(methods, operation.method) {
			t.Errorf("preflight allows %q, not %s for %s", methods, operation.method, operation.name)
		}
	}
	if allowed.Code != http.StatusNoContent ||
		allowed.Header().Get("Access-Control-Allow-Origin") != allowedOrigin ||
		!strings.Contains(allowed.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Errorf("allowed origin preflight = %d %v", allowed.Code, allowed.Header())
	}
	if allowed.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("cookies are allowed cross-origin")
	}
	denied := preflight("https://evil.example")
	deniedOrigin := denied.Header().Get("Access-Control-Allow-Origin")
	if denied.Code != http.StatusForbidden || deniedOrigin != "" {
		t.Errorf("unknown origin preflight = %d %v", denied.Code, denied.Header())
	}
}

// An allowed origin can read Retry-After, so the web app knows how long to wait
// after a 429. Other origins can read no headers.
func TestCrossOriginResponsesExposeRetryAfter(t *testing.T) {
	f := newFixture(t)
	get := func(origin string) http.Header {
		request := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
			"/api/v1/me", nil)
		request.Header.Set("Origin", origin)
		request.Header.Set("Authorization", "Bearer "+aliceToken)
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, request)
		return recorder.Header()
	}
	if exposed := get(allowedOrigin).Get("Access-Control-Expose-Headers"); exposed != "Retry-After" {
		t.Errorf("allowed origin: Access-Control-Expose-Headers = %q, want Retry-After", exposed)
	}
	if exposed := get("https://evil.example").Get("Access-Control-Expose-Headers"); exposed != "" {
		t.Errorf("unknown origin: Access-Control-Expose-Headers = %q, want none", exposed)
	}
}

func TestLargeBodiesAreRefused(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	huge := map[string]any{"name": strings.Repeat("x", 2<<20)}
	f.expect(http.StatusRequestEntityTooLarge, http.MethodPost, "/api/v1/tokens", aliceToken, huge)
}

func TestReadiness(t *testing.T) {
	handler := mustNew(t, server.Config{
		Database: failingDatabase{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("readyz without a database = %d", recorder.Code)
	}
}

type failingDatabase struct{}

func (failingDatabase) Ping(context.Context) error { return errors.New("down") }

func (failingDatabase) Health(context.Context) (store.DatabaseHealth, error) {
	return store.DatabaseHealth{}, errors.New("down")
}

func jsonDecode(data []byte, value any) error {
	return json.Unmarshal(data, value)
}

// Query parameters are bound after authorisation, so a non-administrator's
// malformed request is refused and audited, not answered with a parse error.
func TestRefusalPrecedesParameterBinding(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/records?limit=many", bobToken, nil)
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if !strings.Contains(audit.raw, `"target":"ListRecords"`) {
		t.Errorf("no access.denied event for ListRecords: %s", audit.raw)
	}
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/records?limit=many", aliceToken, nil)
}

// A non-administrator cannot find out which routes exist, because an unknown
// one is refused like any other.
func TestUnknownRoutesAreRefusedForNonAdministrators(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/nothing-here", bobToken, nil)
	f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/nothing-here", aliceToken, nil)
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if !strings.Contains(audit.raw, `"target":"unknown route"`) {
		t.Errorf("no access.denied event for the unknown route: %s", audit.raw)
	}
}

// Self-service routes answer 409 for people from another provider. Local
// accounts are not configured here.
func TestSelfServiceNeedsALocalAccount(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.expect(http.StatusConflict, http.MethodPatch, "/api/v1/me", aliceToken,
		map[string]any{"name": "Alice"})
	f.expect(http.StatusConflict, http.MethodPost, "/api/v1/me/password", aliceToken,
		map[string]any{"current_password": "a", "new_password": strings.Repeat("b", 15)})
	f.expect(http.StatusConflict, http.MethodPost, "/api/v1/me/mfa-reset", aliceToken,
		map[string]any{"current_password": "a"})
}
