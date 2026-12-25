package server_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/api"
	"github.com/ilunesec/ilune/internal/access"
)

// contractOperation is an operation in the API contract and the lowest role for
// it.
type contractOperation struct {
	method, path, name string
	role               access.Role
}

var pathParameter = regexp.MustCompile(`\{[^}]+\}`)

// contractOperations reads every operation from the contract and fills in the
// path parameters. The values do not need to exist, because a refusal comes
// first and an allowed call gets 400 or 404 without changing anything.
func contractOperations(t *testing.T) []contractOperation {
	t.Helper()
	var document struct {
		Paths map[string]map[string]struct {
			OperationID string `yaml:"operationId"`
			Role        string `yaml:"x-ilune-role"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.OpenAPI, &document); err != nil {
		t.Fatalf("read the contract: %v", err)
	}
	var operations []contractOperation
	for path, methods := range document.Paths {
		for method, entry := range methods {
			role := access.Role(entry.Role)
			if entry.Role == "signed-in" {
				role = access.RoleNone
			}
			operations = append(operations, contractOperation{
				method: strings.ToUpper(method), name: entry.OperationID, role: role,
				path: "/api/v1" + pathParameter.ReplaceAllString(path,
					"00000000-0000-0000-0000-000000000000"),
			})
		}
	}
	if len(operations) == 0 {
		t.Fatal("the contract has no operations")
	}
	return operations
}

// Each caller can call exactly the operations that their role allows, both when
// signed in and with an API token. No body is sent, so an allowed call changes
// nothing.
func TestEveryOperationFollowsTheRoleTable(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	f.setRole(bob, access.RoleOperator)
	f.setRole(carol, access.RoleViewer)
	callers := []struct {
		name  string
		token string
		role  access.Role
	}{
		{"pending person", daveToken, access.RoleNone},
		{"viewer", carolToken, access.RoleViewer},
		{"operator", bobToken, access.RoleOperator},
		{"administrator", aliceToken, access.RoleAdministrator},
	}
	// Viewers cannot create API tokens, so only Operators and Administrators hold one.
	for _, caller := range callers[2:] {
		created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", caller.token,
			map[string]any{"name": "role table"})
		token, _ := created.body["token"].(string)
		callers = append(callers, struct {
			name  string
			token string
			role  access.Role
		}{caller.name + "'s token", token, caller.role})
	}
	// Only a signed-in person makes tokens, so a token cannot outlive its own
	// revocation through the tokens it made.
	peopleOnly := map[string]bool{
		"createToken": true, "addScanner": true, "replaceScannerToken": true,
		"renameMe": true, "changeMyPassword": true, "resetMyMfa": true,
	}
	for _, operation := range contractOperations(t) {
		for _, caller := range callers {
			res := f.call(operation.method, operation.path, caller.token, nil)
			isToken := strings.HasSuffix(caller.name, "'s token")
			allowed := caller.role.AtLeast(operation.role) &&
				(!peopleOnly[operation.name] || !isToken)
			refused := res.status == http.StatusForbidden && res.body["title"] == "Forbidden"
			if allowed == refused {
				t.Errorf("%s as %s = %d, want allowed=%v (needs %q): %s", operation.name,
					caller.name, res.status, allowed, operation.role, res.raw)
			}
		}
	}
}

// This checks one operation from each row of the table below.
func TestContractRolesFollowTheSpec(t *testing.T) {
	want := map[string]access.Role{
		"listRecords":        access.RoleViewer,        // read inventory
		"downloadReport":     access.RoleViewer,        // download reports
		"createToken":        access.RoleOperator,      // their own API tokens
		"createSource":       access.RoleOperator,      // sources
		"setSchedule":        access.RoleOperator,      // schedules
		"requestScan":        access.RoleOperator,      // scans
		"uploadScan":         access.RoleOperator,      // uploads
		"assignOwner":        access.RoleOperator,      // owners
		"setUserRole":        access.RoleAdministrator, // grant roles
		"createLocalAccount": access.RoleAdministrator, // manage local accounts
		"listAudit":          access.RoleAdministrator, // the audit log
	}
	for _, operation := range contractOperations(t) {
		role, ok := want[operation.name]
		if !ok {
			continue
		}
		delete(want, operation.name)
		if operation.role != role {
			t.Errorf("%s needs %q in the contract, want %q", operation.name, operation.role, role)
		}
	}
	for name := range want {
		t.Errorf("the contract has no operation %s", name)
	}
}
