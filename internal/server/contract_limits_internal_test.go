package server

import (
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/api"
)

// The bounded lists' responses state the limit the server enforces.
func TestContractResponseLimitsMatchServer(t *testing.T) {
	var document struct {
		Paths map[string]struct {
			Get struct {
				Responses map[string]struct {
					Content map[string]struct {
						Schema struct {
							MaxItems int `yaml:"maxItems"`
						} `yaml:"schema"`
					} `yaml:"content"`
				} `yaml:"responses"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.OpenAPI, &document); err != nil {
		t.Fatalf("read the contract: %v", err)
	}
	limits := map[string]int{
		"/users":  maxPage,
		"/people": maxPage,
		// The LIMIT of ObjectVersions in internal/store/queries/inventory.sql.
		"/objects/{id}/history": 100,
	}
	for path, want := range limits {
		got := document.Paths[path].Get.Responses["200"].Content["application/json"].Schema.MaxItems
		if got != want {
			t.Errorf("GET %s maxItems = %d, want %d", path, got, want)
		}
	}
}
