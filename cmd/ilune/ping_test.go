package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
)

// pingConfig writes a scanner configuration with a server section for address
// and the fake sources keys, and returns its path.
func pingConfig(t *testing.T, address string, keys ...string) string {
	t.Helper()
	content := "server:\n  url: " + address + "\n  token: ${ILUNE_TEST_PING_TOKEN}\nsources:\n"
	for _, key := range keys {
		content += "  " + key + ":\n    integration: fake\n    credential: {type: azure_cli}\n" +
			"    hosts: [source.example]\n    settings: {tenant_id: \"1111\"}\n"
	}
	path := filepath.Join(t.TempDir(), "ilune.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A ping checks the selected sign-ins and reports every source in the file. The reply says:
//   - which sources are on the scanner's list
//   - which are not
//   - which are on the list but not in the file
//   - which scans are requested
func TestPingReportsTheScanner(t *testing.T) {
	useFake(t, nil) // registers the fake integration before the control plane lists them
	plane := startControlPlane(t)
	createSource(t, plane.address, plane.token, "listed")
	createTenantSource(t, plane.address, plane.token, "missing", "2222")
	scanner, err := plane.service.AddScanner(t.Context(), plane.admin, access.ScannerSettings{
		Name: "ci", Environment: "production", Sources: []string{"listed", "missing"},
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := plane.service.RequestScans(t.Context(), plane.admin, scanner.ScannerID, nil,
		false); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ILUNE_TEST_PING_TOKEN", scanner.Value)
	config := pingConfig(t, plane.address, "listed", "stranger")

	code, stdout, stderr := runCommand(t, t.Context(), "ping", "-c", config, "-s", "listed")
	if code != cli.ExitOK {
		t.Fatalf("ping exited %d: %s", code, stderr)
	}
	for _, want := range []string{
		"listed (fake)", "Reported to Ilune as scanner ci.", "Configured: listed",
		"not uploaded: stranger (fake)", "not in this file: missing",
		"Scans requested: listed, missing",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if slices.Contains(strings.Split(stdout, "\n"), "stranger (fake)") {
		t.Errorf("a source --source left out was checked:\n%s", stdout)
	}
}

func TestPingNeedsAScannerAndAServer(t *testing.T) {
	useFake(t, nil)
	plane := startControlPlane(t)
	t.Setenv("ILUNE_TEST_PING_TOKEN", plane.token)
	code, _, stderr := runCommand(t, t.Context(), "ping", "-c",
		pingConfig(t, plane.address, "test"))
	if code != cli.ExitUsage || !strings.Contains(stderr, "403") {
		t.Errorf("ping with a role token = %d, %q; want 3 and 403", code, stderr)
	}
	code, _, stderr = runCommand(t, t.Context(), "ping", "-c", useFake(t, nil))
	if code != cli.ExitUsage || !strings.Contains(stderr, "has no server section") {
		t.Errorf("ping without a server = %d, %q", code, stderr)
	}
}

// A ping reads its token only from the variable that server.token names, so the error for a missing
// token names that variable.
func TestPingNamesItsTokenVariable(t *testing.T) {
	useFake(t, nil)
	t.Setenv("ILUNE_TEST_PING_TOKEN", "")
	t.Setenv("ILUNE_TEST_PING_TOKEN"+cli.FileSuffix, "")
	code, _, stderr := runCommand(t, t.Context(), "ping", "-c",
		pingConfig(t, "https://ilune.example.com", "test"))
	if code != cli.ExitUsage || !strings.Contains(stderr, "set ILUNE_TEST_PING_TOKEN, the variable") {
		t.Errorf("exit %d, %q", code, stderr)
	}
}
