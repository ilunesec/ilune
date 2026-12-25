package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

// secretFile writes content to a file and returns its path.
func secretFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestImportAndServeReadTheDatabaseURLFromAFile(t *testing.T) {
	t.Setenv(databaseURLVariable, "")
	t.Setenv(databaseURLVariable+cli.FileSuffix, secretFile(t, "postgres://from-file\n"))
	t.Setenv("ILUNE_OIDC_ISSUER", "https://dex.example")
	t.Setenv("ILUNE_OIDC_AUDIENCE", "ilune")
	config, err := loadServeConfig()
	if err != nil || config.databaseURL != "postgres://from-file" {
		t.Errorf("databaseURL %q, err %v", config.databaseURL, err)
	}
	t.Setenv(databaseURLVariable, "postgres://from-variable")
	if _, err := loadServeConfig(); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("serve with both: err = %v", err)
	}
	code, _, stderr := runCommand(t, context.Background(), "import", "--source", "c",
		secretFile(t, "{}"))
	if code != cli.ExitUsage || !strings.Contains(stderr, "not both") {
		t.Errorf("import with both: exit %d, stderr %q", code, stderr)
	}
}

// import connects to the database that the file names. The test uses a host that cannot exist, so
// that it shows up in the connection error.
func TestImportUsesTheDatabaseURLFromTheFile(t *testing.T) {
	t.Setenv(databaseURLVariable, "")
	t.Setenv(databaseURLVariable+cli.FileSuffix, secretFile(t,
		"postgres://ilune@from-the-file.invalid:5432/ilune?connect_timeout=2"))
	_, _, stderr := runCommand(t, context.Background(), "import", "--source", "c",
		secretFile(t, "{}"))
	if !strings.Contains(stderr, "from-the-file.invalid") {
		t.Errorf("stderr = %q, want a connection error for the file's host", stderr)
	}
}
