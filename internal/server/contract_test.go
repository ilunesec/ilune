package server_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/api"
)

// contractSchema is the part of a parameter schema the bounds checks need.
type contractSchema struct {
	Ref     string   `yaml:"$ref"`
	Type    string   `yaml:"type"`
	Enum    []string `yaml:"enum"`
	Minimum *int64   `yaml:"minimum"`
}

type contractParameter struct {
	Ref    string         `yaml:"$ref"`
	Name   string         `yaml:"name"`
	In     string         `yaml:"in"`
	Schema contractSchema `yaml:"schema"`
}

type contract struct {
	Paths map[string]map[string]struct {
		Parameters []contractParameter `yaml:"parameters"`
	} `yaml:"paths"`
	Components struct {
		Parameters map[string]contractParameter `yaml:"parameters"`
		Schemas    map[string]contractSchema    `yaml:"schemas"`
	} `yaml:"components"`
}

// boundedQuery is one out-of-bounds value for a GET query parameter.
type boundedQuery struct{ path, query string }

// outOfBoundsQueries lists, for every GET query parameter the contract bounds
// with an enum or a minimum, a value the contract does not allow.
func outOfBoundsQueries(t *testing.T) []boundedQuery {
	t.Helper()
	var doc contract
	if err := yaml.Unmarshal(api.OpenAPI, &doc); err != nil {
		t.Fatalf("read the contract: %v", err)
	}
	var queries []boundedQuery
	for path, methods := range doc.Paths {
		for _, p := range methods["get"].Parameters {
			if p.Ref != "" {
				p = doc.Components.Parameters[strings.TrimPrefix(p.Ref, "#/components/parameters/")]
			}
			schema := p.Schema
			if schema.Ref != "" {
				schema = doc.Components.Schemas[strings.TrimPrefix(schema.Ref, "#/components/schemas/")]
			}
			if p.In != "query" {
				continue
			}
			if len(schema.Enum) > 0 {
				queries = append(queries, boundedQuery{path, p.Name + "=not-in-the-enum"})
			}
			if schema.Type == "integer" && schema.Minimum != nil {
				queries = append(queries, boundedQuery{path, fmt.Sprintf("%s=%d", p.Name, *schema.Minimum-1)})
			}
		}
	}
	slices.SortFunc(queries, func(a, b boundedQuery) int {
		return strings.Compare(a.path+a.query, b.path+b.query)
	})
	return queries
}

// The generated code does not check enums or minimums, so every bound on a
// query parameter must be checked by the server.
func TestQueryBoundsInTheContractAreEnforced(t *testing.T) {
	f := newFixture(t)
	f.becomeAdmin()
	queries := outOfBoundsQueries(t)
	if len(queries) < 6 {
		t.Fatalf("found only %d bounded query parameters: %v", len(queries), queries)
	}
	for _, q := range queries {
		path := strings.ReplaceAll(q.path, "{id}", "00000000-0000-0000-0000-000000000001")
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1"+path+"?"+q.query, aliceToken, nil)
	}
}
