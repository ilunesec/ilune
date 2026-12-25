// Package integrations lists the connectors built into ilune and ilune-server,
// and creates the client that signs in to a source.
package integrations

import (
	"maps"
	"net/http"
	"os"
	"slices"

	"github.com/ilunesec/ilune/connectors/azure"
	"github.com/ilunesec/ilune/connectors/entra"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

// Registry maps an integration ID to its connector.
type Registry map[string]func() sdk.Connector

// added holds the connectors that build tags add to the registry.
var added = Registry{}

// Connectors returns every connector in this build. Each call returns a new map, so that tests can
// add to it. A release build has Entra ID and Azure. The experimental tag adds the others.
func Connectors() Registry {
	registry := Registry{
		"azure": func() sdk.Connector { return azure.New() },
		"entra": func() sdk.Connector { return entra.New() },
	}
	maps.Copy(registry, added)
	return registry
}

// Metadata returns each connector's metadata, which is used to check the
// scanner configuration.
func (registry Registry) Metadata() map[string]sdk.Metadata {
	all := make(map[string]sdk.Metadata, len(registry))
	for id, build := range registry {
		all[id] = build().Metadata()
	}
	return all
}

// Find returns an integration's metadata.
func (registry Registry) Find(id string) (sdk.Metadata, bool) {
	build, ok := registry[id]
	if !ok {
		return sdk.Metadata{}, false
	}
	return build().Metadata(), true
}

// List returns every connector's metadata, sorted by ID.
func (registry Registry) List() []sdk.Metadata {
	ids := slices.Sorted(maps.Keys(registry))
	metas := make([]sdk.Metadata, 0, len(ids))
	for _, id := range ids {
		metas = append(metas, registry[id]().Metadata())
	}
	return metas
}

// NewClient returns the HTTP client that signs in to a source.
func NewClient(source scanconfig.Source, signIn sdk.SignIn) (*http.Client, error) {
	signer, err := source.Signer(signIn, nil)
	if err != nil {
		return nil, err
	}
	return source.Client(signer, nil), nil
}

// LoadConfig reads and checks the scanner configuration. The path comes from
// flag or the environment.
func LoadConfig(flag string, integrations map[string]sdk.Metadata) (scanconfig.File, error) {
	path, err := scanconfig.Path(flag, os.Getenv)
	if err != nil {
		return scanconfig.File{}, err
	}
	file, _, err := scanconfig.Load(path, scanconfig.Options{
		Integrations: integrations, LookupEnv: os.LookupEnv,
	})
	return file, err
}
