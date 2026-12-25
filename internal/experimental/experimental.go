// Package experimental names the integrations that releases do not include.
//
// Their connectors are in the source code and are tested, but ilune and ilune-server register them
// only when built with the experimental tag.
package experimental

import (
	"fmt"
	"slices"
)

// IDs are the experimental integrations, sorted. A test in internal/integrations checks that they
// are the ones the experimental tag adds.
var IDs = []string{
	"akeyless", "aws", "conjur", "delinea_secret_server", "gcp", "github", "gitlab", "kubernetes",
	"vault",
}

// Missing explains why this build does not have the integration id. It returns "" if id is not an
// experimental integration. Call it only for an integration that the build lacks.
func Missing(id string) string {
	if !slices.Contains(IDs, id) {
		return ""
	}
	return fmt.Sprintf("integration %q is experimental and not in this build; "+
		"to use it, build Ilune from source with the experimental tag "+
		"(go build -tags experimental, or GO_TAGS=experimental for the container images)", id)
}
