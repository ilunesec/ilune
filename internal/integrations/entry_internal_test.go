package integrations

import (
	"maps"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/internal/experimental"
	"github.com/ilunesec/ilune/internal/scanconfig"
)

func TestConnectorsGiveTheirHosts(t *testing.T) {
	for id, test := range map[string]struct {
		settings map[string]string
		want     []string
	}{
		"akeyless": {nil, []string{"api.akeyless.io"}},
		"github": {
			map[string]string{"api_url": "https://GHE.example.com/api/v3"},
			[]string{"ghe.example.com"},
		},
		"entra": {nil, []string{"graph.microsoft.com"}},
		"azure": {nil, []string{"management.azure.com", "*.vault.azure.net"}},
		"vault": {
			map[string]string{"address": "https://vault.example.com:8200"},
			[]string{"vault.example.com"},
		},
		"gitlab": {
			map[string]string{"url": "https://gitlab.example.com"}, []string{"gitlab.example.com"},
		},
		"kubernetes": {
			map[string]string{"server": "https://k8s.example.com:6443"}, []string{"k8s.example.com"},
		},
		"conjur": {
			map[string]string{"url": "https://conjur.example.com/api"},
			[]string{"conjur.example.com"},
		},
		"delinea_secret_server": {
			map[string]string{"url": "https://ss.example.com/SecretServer"}, []string{"ss.example.com"},
		},
		"gcp": {nil, []string{"secretmanager.googleapis.com"}},
		"aws": {
			map[string]string{
				"account_id": "111122223333", "regions": "eu-west-1, US-EAST-1,eu-west-1",
			},
			[]string{
				"secretsmanager.eu-west-1.amazonaws.com", "secretsmanager.us-east-1.amazonaws.com",
			},
		},
	} {
		meta, ok := Connectors().Find(id)
		if !ok && experimental.Missing(id) != "" {
			continue // the run with the experimental tag checks it
		}
		if !ok {
			t.Fatalf("no connector %q", id)
		}
		if got := meta.Hosts(test.settings); !slices.Equal(got, test.want) {
			t.Errorf("%s hosts = %q, want %q", id, got, test.want)
		}
	}
}

// Without a host, no configuration entry can be generated.
func TestConnectorsGiveNoHostForAnInvalidSetting(t *testing.T) {
	for id, settings := range map[string]map[string]string{
		"vault":  {"address": "http://vault.example.com"},
		"aws":    {"account_id": "1", "regions": "eu-west-1"},
		"github": {"api_url": "not a url"},
	} {
		meta, ok := Connectors().Find(id)
		if !ok {
			continue // the run with the experimental tag checks it
		}
		if got := meta.Hosts(settings); got != nil {
			t.Errorf("%s hosts = %q, want none", id, got)
		}
	}
}

// The entry generated for a recommended credential type must parse.
func TestRecommendedCredentialTypesRender(t *testing.T) {
	recommended := map[string]string{}
	for _, meta := range Connectors().List() {
		if meta.SignIn.CredentialType == "" {
			continue
		}
		recommended[meta.ID] = meta.SignIn.CredentialType
		_, err := scanconfig.RenderEntry(scanconfig.EntrySource{
			Name: "prod", Settings: map[string]string{"tenant_id": "11111111-1111-1111-1111-111111111111"},
		}, meta)
		if err != nil {
			t.Errorf("%s: %v", meta.ID, err)
		}
	}
	want := map[string]string{"entra": "workload_identity", "azure": "managed_identity"}
	if !maps.Equal(recommended, want) {
		t.Errorf("recommended %v, want %v", recommended, want)
	}
}
