package signin

import (
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/api"
)

// Only requests have a list limit in the API contract. Responses come from
// Dex's configuration, which is not limited.
func TestContractListLimitsMatchValidation(t *testing.T) {
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					MaxItems int `yaml:"maxItems"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(api.OpenAPI, &document); err != nil {
		t.Fatalf("read the contract: %v", err)
	}
	want := map[string]int{"SignInProviderSettings": maxListItems, "SignInProvider": 0}
	for schema, limit := range want {
		for _, field := range []string{"hosted_domains", "orgs"} {
			if got := document.Components.Schemas[schema].Properties[field].MaxItems; got != limit {
				t.Errorf("%s.%s maxItems = %d, want %d", schema, field, got, limit)
			}
		}
	}
}
