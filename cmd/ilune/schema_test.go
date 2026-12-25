//go:build !experimental

// The published schema describes the release build, which has no experimental integrations.

package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

// schemaFile is the published JSON Schema of ilune.yaml.
const schemaFile = "../../docs/reference/ilune.schema.json"

func TestSchemaFileIsCurrent(t *testing.T) {
	code, schema, stderr := runCommand(t, context.Background(), "validate", "--schema")
	if code != cli.ExitOK || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	if !json.Valid([]byte(schema)) {
		t.Fatalf("--schema printed no JSON:\n%s", schema)
	}
	got, err := os.ReadFile(schemaFile)
	if err != nil || string(got) != schema {
		t.Errorf("%s is out of date (%v); run go run ./cmd/ilune validate --schema > "+
			"docs/reference/ilune.schema.json", schemaFile, err)
	}
	code, _, stderr = runCommand(t, context.Background(), "validate", "--schema", "--json")
	if code != cli.ExitUsage || !strings.Contains(stderr, "none of the others can be") {
		t.Errorf("--schema with --json: exit code %d, stderr %q; want it refused", code, stderr)
	}
}
