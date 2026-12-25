package scanconfig_test

import (
	"strings"
	"testing"

	"github.com/ilunesec/ilune/connectors/entra"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

// A release build does not have vault. The error must not read like a typing mistake.
func TestAnExperimentalIntegrationIsExplained(t *testing.T) {
	released := map[string]sdk.Metadata{"entra": entra.New().Metadata()}
	_, problems, err := scanconfig.Parse("ilune.yaml", []byte("sources:\n  p:\n"+
		"    integration: vault\n    hosts: [vault.example.com]\n"+
		"    credential: {type: vault_token, secret_env: VAULT_TOKEN}\n"+
		"    settings: {address: 'https://vault.example.com'}\n    env: production\n"),
		scanconfig.Options{Integrations: released})
	if err == nil || len(problems) != 1 {
		t.Fatalf("problems = %v, err = %v; want one error", problems, err)
	}
	got := problems[0].Message
	wants := []string{`"vault" is experimental`, "not in this build", "-tags experimental"}
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("message %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "is not an integration") {
		t.Errorf("message %q reads like a typing mistake", got)
	}
}
