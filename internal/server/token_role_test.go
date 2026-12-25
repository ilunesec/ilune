package server_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/access"
)

// An administrator's Viewer token reads but cannot act as an Operator, and
// the token list and audit log name the role it was given.
func TestATokenActsWithTheRoleItWasGiven(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
		map[string]any{"name": "report", "role": "viewer"})
	token, _ := created.body["token"].(string)
	if created.body["role"] != "viewer" {
		t.Errorf("created token = %v, want role viewer", created.body)
	}
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/runs", token, nil)
	f.expect(http.StatusForbidden, http.MethodPost, "/api/v1/sources", token, map[string]any{})
	me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil)
	if me.body["role"] != "viewer" {
		t.Errorf("me with the viewer token = %v, want role viewer", me.body)
	}
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/tokens", aliceToken, nil)
	if !strings.Contains(listed.raw, `"role":"viewer"`) {
		t.Errorf("token list = %s, want the token's role viewer", listed.raw)
	}
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if !strings.Contains(audit.raw, `"role":"viewer"`) {
		t.Errorf("audit log = %s, want api_token.created with role viewer", audit.raw)
	}
}

// A token made without a role gets the role its creator has when it is made.
func TestATokenWithoutARoleActsWithItsCreatorsRole(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
		map[string]any{"name": "admin-script"})
	if created.body["role"] != "administrator" {
		t.Errorf("created token = %v, want role administrator", created.body)
	}
	token, _ := created.body["token"].(string)
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/users", token, nil)
}

// A role above the caller's, or one Ilune does not know, is a bad request and
// makes no token.
func TestATokenRoleAboveTheCallersIsRefused(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.setRole(bob, access.RoleOperator)
	refused := f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/tokens", bobToken,
		map[string]any{"name": "ci", "role": "administrator"})
	if !strings.Contains(refused.raw, "above your own role") {
		t.Errorf("refusal = %s, want it to say the role is above the caller's", refused.raw)
	}
	for _, role := range []string{"root", "", "Viewer"} {
		f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/tokens", bobToken,
			map[string]any{"name": "ci", "role": role})
	}
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/tokens", bobToken, nil)
	if len(listed.list) != 0 {
		t.Errorf("tokens after refused requests = %s, want none", listed.raw)
	}
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", bobToken,
		map[string]any{"name": "ci", "role": "operator"})
}
