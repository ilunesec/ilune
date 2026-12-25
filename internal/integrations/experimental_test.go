//go:build experimental

package integrations

import (
	"maps"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/internal/experimental"
)

func TestExperimentalBuildHasEveryConnector(t *testing.T) {
	want := []string{
		"akeyless", "aws", "azure", "conjur", "delinea_secret_server", "entra",
		"gcp", "github", "gitlab", "kubernetes", "vault",
	}
	if got := slices.Sorted(maps.Keys(Connectors())); !slices.Equal(got, want) {
		t.Errorf("registered %v, want %v", got, want)
	}
}

// A build without the tag explains a missing connector only if it is on this list.
func TestExperimentalListMatchesTheTag(t *testing.T) {
	if got := slices.Sorted(maps.Keys(added)); !slices.Equal(got, experimental.IDs) {
		t.Errorf("the tag adds %v, but internal/experimental lists %v", got, experimental.IDs)
	}
}
