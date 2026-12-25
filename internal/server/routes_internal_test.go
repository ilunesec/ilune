package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/api"
	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
)

// patternRecorder records the routes the generated code registers.
type patternRecorder struct{ patterns []string }

func (m *patternRecorder) HandleFunc(pattern string, _ func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
}

func (m *patternRecorder) ServeHTTP(http.ResponseWriter, *http.Request) {}

// Every route the generated code serves must have an operation and a role, or
// authorise would refuse it to everyone but administrators.
func TestEveryRouteHasAnOperation(t *testing.T) {
	operations, err := operationsByRoute(api.OpenAPI)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &patternRecorder{}
	apiserver.HandlerWithOptions(apiserver.NewStrictHandler(&handlers{}, nil),
		apiserver.StdHTTPServerOptions{BaseURL: apiBase, BaseRouter: recorder})
	if len(recorder.patterns) == 0 {
		t.Fatal("the generated code registered no routes")
	}
	for _, pattern := range recorder.patterns {
		if operations[pattern].name == "" {
			t.Errorf("route %q has no operation in the contract", pattern)
		}
	}
	me := operations["GET "+apiBase+"/me"]
	if me.name != "GetMe" || me.role != access.RoleNone {
		t.Errorf("GET /me = %+v, want GetMe open to any signed-in caller", me)
	}
	audit := operations["GET "+apiBase+"/audit"]
	if audit.role != access.RoleAdministrator {
		t.Errorf("GET /audit = %+v, want administrators only", audit)
	}
}

// A contract operation with a missing or unknown role is an error, so it can
// never be open by accident.
func TestAnOperationNeedsAKnownRole(t *testing.T) {
	const contract = `
paths:
  /things:
    get:
      operationId: listThings
      ROLE
`
	for _, role := range []string{"", "x-ilune-role: admin", "x-ilune-role: Viewer"} {
		_, err := operationsByRoute([]byte(strings.Replace(contract, "ROLE", role, 1)))
		if err == nil || !strings.Contains(err.Error(), "listThings") {
			t.Errorf("role %q: error = %v, want one naming listThings", role, err)
		}
	}
	routes, err := operationsByRoute([]byte(strings.Replace(contract, "ROLE",
		"x-ilune-role: operator", 1)))
	if err != nil || routes["GET "+apiBase+"/things"].role != access.RoleOperator {
		t.Errorf("operator role = %+v, %v", routes, err)
	}
}

// Parameters shared by a path's operations are not an operation, and do not
// stop the table from loading.
func TestPathParametersAreNotOperations(t *testing.T) {
	const contract = `
paths:
  /things/{id}:
    parameters:
      - { name: id, in: path, required: true, schema: { type: string } }
    get:
      operationId: getThing
      x-ilune-role: viewer
`
	routes, err := operationsByRoute([]byte(contract))
	thing := routes["GET "+apiBase+"/things/{id}"]
	if err != nil || len(routes) != 1 || thing.role != access.RoleViewer {
		t.Errorf("routes = %+v, %v; want only GET /things/{id} for viewers", routes, err)
	}
}

// A contract that cannot be mapped to roles stops the server from starting,
// instead of leaving every route to administrators alone.
func TestAnUnreadableContractStopsTheServer(t *testing.T) {
	for name, contract := range map[string]string{
		"not YAML": "paths: [not a map",
		"unknown role": `
paths:
  /things:
    get:
      operationId: listThings
      x-ilune-role: superuser
`,
	} {
		if _, err := newHandler(Config{}, []byte(contract)); err == nil {
			t.Errorf("%s: the server started with a contract it could not map", name)
		}
	}
}
