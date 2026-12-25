package entra

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/conformance"
)

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Fixture{
		Setup: func(t *testing.T) (sdk.Connector, *http.Client) {
			t.Helper()
			f := newFakeGraph(t)
			connector := &Connector{
				graphBase: f.server.URL,
				now:       func() time.Time { return scanTime },
				sleep:     func(context.Context, time.Duration) error { return nil },
			}
			return connector, f.server.Client()
		},
		Config: map[string]string{configTenantID: testTenant},
	})
}
