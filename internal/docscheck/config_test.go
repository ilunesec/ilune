package docscheck_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/connectors/akeyless"
	"github.com/ilunesec/ilune/connectors/aws"
	"github.com/ilunesec/ilune/connectors/azure"
	"github.com/ilunesec/ilune/connectors/conjur"
	"github.com/ilunesec/ilune/connectors/delinea"
	"github.com/ilunesec/ilune/connectors/entra"
	"github.com/ilunesec/ilune/connectors/gcp"
	"github.com/ilunesec/ilune/connectors/github"
	"github.com/ilunesec/ilune/connectors/gitlab"
	"github.com/ilunesec/ilune/connectors/kubernetes"
	"github.com/ilunesec/ilune/connectors/vault"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

func TestPagesConfigurationExamplesAreValid(t *testing.T) {
	integrations := map[string]sdk.Metadata{}
	for _, connector := range []sdk.Connector{
		akeyless.New(), aws.New(), azure.New(), conjur.New(), delinea.New(),
		entra.New(), gcp.New(), github.New(), gitlab.New(), kubernetes.New(),
		vault.New(),
	} {
		integrations[connector.Metadata().ID] = connector.Metadata()
	}
	pages, err := filepath.Glob(connectPage("*") + ".md")
	if err != nil {
		t.Fatal(err)
	}
	setups, err := filepath.Glob(setupPage("*") + ".md")
	if err != nil {
		t.Fatal(err)
	}
	pages = append(pages, setups...)
	examples := 0
	for _, page := range pages {
		page = strings.TrimSuffix(page, ".md")
		for _, block := range codeBlocks(t, page, "yaml") {
			if !strings.HasPrefix(block, "sources:") || strings.Contains(block, "<integration ID>") {
				continue
			}
			examples++
			_, problems, _ := scanconfig.Parse(page+".md", []byte(block),
				scanconfig.Options{Integrations: integrations})
			for _, problem := range problems {
				// The examples use placeholders.
				if strings.Contains(problem.Message, "ca_file: read ca_file") ||
					strings.Contains(problem.Message, "still holds a placeholder") {
					continue
				}
				t.Errorf("%s example: %s", page, problem.At(page+".md"))
			}
		}
	}
	if examples < len(integrations) {
		t.Errorf("found %d examples, want one for each of the %d integrations at least",
			examples, len(integrations))
	}
}
