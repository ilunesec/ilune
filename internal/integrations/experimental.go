//go:build experimental

package integrations

import (
	"maps"

	"github.com/ilunesec/ilune/connectors/akeyless"
	"github.com/ilunesec/ilune/connectors/aws"
	"github.com/ilunesec/ilune/connectors/conjur"
	"github.com/ilunesec/ilune/connectors/delinea"
	"github.com/ilunesec/ilune/connectors/gcp"
	"github.com/ilunesec/ilune/connectors/github"
	"github.com/ilunesec/ilune/connectors/gitlab"
	"github.com/ilunesec/ilune/connectors/kubernetes"
	"github.com/ilunesec/ilune/connectors/vault"
	"github.com/ilunesec/ilune/sdk"
)

// Releases leave these connectors out, because they are not finished. internal/experimental lists
// the same IDs for the messages that a build without them shows.
func init() {
	maps.Copy(added, Registry{
		"akeyless":              func() sdk.Connector { return akeyless.New() },
		"aws":                   func() sdk.Connector { return aws.New() },
		"conjur":                func() sdk.Connector { return conjur.New() },
		"delinea_secret_server": func() sdk.Connector { return delinea.New() },
		"gcp":                   func() sdk.Connector { return gcp.New() },
		"github":                func() sdk.Connector { return github.New() },
		"gitlab":                func() sdk.Connector { return gitlab.New() },
		"kubernetes":            func() sdk.Connector { return kubernetes.New() },
		"vault":                 func() sdk.Connector { return vault.New() },
	})
}
