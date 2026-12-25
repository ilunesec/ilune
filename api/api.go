// Package api holds Ilune's OpenAPI contract. The control plane serves it so
// clients, including the web UI's generators and automation, can read it.
package api

import _ "embed"

// OpenAPI is the contract, as YAML.
//
//go:embed openapi.yaml
var OpenAPI []byte
