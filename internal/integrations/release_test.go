//go:build !experimental

package integrations

import (
	"maps"
	"slices"
	"testing"
)

// Releases are built without tags, so an unfinished connector must not be registered here.
func TestReleaseBuildHasOnlyEntraAndAzure(t *testing.T) {
	want := []string{"azure", "entra"}
	if got := slices.Sorted(maps.Keys(Connectors())); !slices.Equal(got, want) {
		t.Errorf("registered %v, want %v", got, want)
	}
}
