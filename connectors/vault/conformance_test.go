package vault

import (
	"net/http"
	"testing"

	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/conformance"
)

// The fake keeps nothing between runs, so all runs can share one server and its
// address.
func TestConformance(t *testing.T) {
	f := newFakeVault(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}
