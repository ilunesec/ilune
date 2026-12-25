package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

func TestDexCertsCreatesOnceThenLeavesThemAlone(t *testing.T) {
	dir := t.TempDir()
	for _, want := range []string{"created", "already exist"} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"dex-certs", "--dir", dir}, &stdout, &stderr)
		if code != cli.ExitOK || !strings.Contains(stdout.String(), want) {
			t.Errorf("dex-certs = %d, %q, %q; want %q", code, stdout.String(), stderr.String(), want)
		}
	}
	// If dex-certs made a set and part of it is missing, it writes a new set. The output says why,
	// and that a running ilune-server reads it.
	if err := os.Remove(filepath.Join(dir, "ilune.key")); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"dex-certs", "--dir", dir}, &stdout, &stderr)
	if out := stdout.String(); code != cli.ExitOK || !strings.Contains(out, "some were missing") ||
		!strings.Contains(out, "next call to Dex") {
		t.Errorf("with a file of its own set missing = %d, %q, %q; want a new set, why and "+
			"when ilune-server uses it", code, out, stderr.String())
	}
	// Without the marker, the set belongs to the operator, and dex-certs refuses a partial one.
	for _, name := range []string{"ilune-generated", "ilune.key"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"dex-certs", "--dir", dir}, &stdout,
		&stderr); code != cli.ExitFailed || !strings.Contains(stderr.String(), "remove them all") {
		t.Errorf("with a file of an operator's set missing = %d, %q; want a failure that says "+
			"what to do", code, stderr.String())
	}
}

// A run that fails after it moved some certificates into place says that they may have changed and
// that ilune-server reads them again, because Dex may already read the new ones. A run that fails
// before it moved any does not say so. A directory where a file should go makes the move fail.
func TestDexCertsSaysFilesChangedOnlyWhenTheyMoved(t *testing.T) {
	cases := map[string]struct {
		blocked string
		changed bool
	}{
		"after two certificates moved": {blocked: "dex.key", changed: true},
		"at the marker, before any":    {blocked: "ilune-generated", changed: false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			// The marker makes the blocked file count as a partial set of Ilune's.
			if err := os.WriteFile(filepath.Join(dir, "ilune-generated"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			blocked := filepath.Join(dir, c.blocked)
			if err := os.RemoveAll(blocked); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"dex-certs", "--dir", dir}, &stdout, &stderr)
			changed := strings.Contains(stderr.String(), "runs again and completes the set")
			if code != cli.ExitFailed || changed != c.changed {
				t.Errorf("dex-certs = %d, %q; want a failure, files-changed note %v", code,
					stderr.String(), c.changed)
			}
		})
	}
}

func TestDexCertsNeedsAFolder(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"dex-certs"}, &stdout, &stderr)
	if code != cli.ExitUsage {
		t.Errorf("dex-certs without -dir = %d, want %d", code, cli.ExitUsage)
	}
}

// Local accounts need every Dex setting or none, so a half-configured control
// plane fails at start instead of at the first account change.
func TestServeNeedsEveryDexSettingOrNone(t *testing.T) {
	t.Setenv(databaseURLVariable, "postgres://example")
	t.Setenv(databaseURLVariable+cli.FileSuffix, "")
	t.Setenv("ILUNE_OIDC_ISSUER", "https://dex.example")
	t.Setenv("ILUNE_OIDC_AUDIENCE", "ilune-web")
	if _, err := loadServeConfig(); err != nil {
		t.Errorf("without Dex settings: %v", err)
	}
	t.Setenv("ILUNE_DEX_GRPC_ADDR", "dex:5557")
	t.Setenv("ILUNE_DEX_GRPC_CA", "/certs/ca.crt")
	_, err := loadServeConfig()
	if err == nil || !strings.Contains(err.Error(), "ILUNE_DEX_GRPC_CERT, ILUNE_DEX_GRPC_KEY") {
		t.Errorf("with half the Dex settings: error = %v, want the missing ones named", err)
	}
	t.Setenv("ILUNE_DEX_GRPC_CERT", "/certs/ilune.crt")
	t.Setenv("ILUNE_DEX_GRPC_KEY", "/certs/ilune.key")
	if config, err := loadServeConfig(); err != nil || config.dex.Addr != "dex:5557" {
		t.Errorf("with every Dex setting = %+v, %v", config.dex, err)
	}
}

// An empty --dir, such as an unset shell variable, is refused before anything is written. It would
// otherwise put the certificates in the current folder.
func TestDexCertsRefusesAnEmptyDir(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"dex-certs", "--dir="}, &stdout, &stderr)
	if code != cli.ExitUsage || !strings.Contains(stderr.String(), "--dir is empty") {
		t.Errorf("exit %d, stderr %q; want a usage error for the empty --dir", code, stderr.String())
	}
	if entries, err := os.ReadDir(cwd); err != nil || len(entries) != 0 {
		t.Errorf("current folder holds %d entries (%v), want none", len(entries), err)
	}
}
