package integrations

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The configuration file and the scan file name connectors by ID, so the IDs
// must match.
func TestConnectorsUseTheirOwnID(t *testing.T) {
	for id, build := range Connectors() {
		if got := build().Metadata().ID; got != id {
			t.Errorf("connector registered as %q declares ID %q", id, got)
		}
	}
}

func TestConnectorsReturnsANewMapEachTime(t *testing.T) {
	first := Connectors()
	first["fake"] = nil
	if _, ok := Connectors()["fake"]; ok {
		t.Error("a change to one registry showed up in the next")
	}
}

func TestFindAndList(t *testing.T) {
	registry := Connectors()
	if meta, ok := registry.Find("entra"); !ok || meta.ID != "entra" {
		t.Errorf("Find(entra) = %q, %v", meta.ID, ok)
	}
	if _, ok := registry.Find("robot"); ok {
		t.Error("Find found an integration that does not exist")
	}
	ids := make([]string, 0, len(registry))
	for _, meta := range registry.List() {
		ids = append(ids, meta.ID)
	}
	if !slices.IsSorted(ids) || len(ids) != len(registry) {
		t.Errorf("List IDs = %v, want every connector sorted by ID", ids)
	}
	if got := registry.Metadata(); len(got) != len(registry) || got["azure"].ID != "azure" {
		t.Errorf("Metadata = %d entries, want one per connector", len(got))
	}
}

func TestLoadConfigNamesAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := LoadConfig(path, Connectors().Metadata()); err == nil ||
		!strings.Contains(err.Error(), "absent.yaml") {
		t.Errorf("LoadConfig(missing) error = %v, want one naming the file", err)
	}
}
