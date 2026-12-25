package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "version", args: []string{"--version"}, wantCode: cli.ExitOK, wantStdout: "dev\n"},
		{name: "help", args: []string{"help"}, wantCode: cli.ExitOK, wantStdout: "Usage:"},
		{name: "no arguments", args: nil, wantCode: cli.ExitUsage, wantStderr: "Usage:"},
		{
			name:       "unknown command",
			args:       []string{"frobnicate"},
			wantCode:   cli.ExitUsage,
			wantStderr: `unknown command "frobnicate"`,
		},
		{
			name: "completion", args: []string{"completion", "bash"}, wantCode: cli.ExitOK,
			wantStdout: "bash completion V2 for ilune",
		},
		{
			name: "a command's help", args: []string{"validate", "--help"}, wantCode: cli.ExitOK,
			wantStdout: "--schema",
		},
		{
			name: "unknown flag", args: []string{"validate", "--nope"}, wantCode: cli.ExitUsage,
			wantStderr: "unknown flag: --nope",
		},
		{
			name: "help for a command that parses its own flags", args: []string{"scan", "--help"},
			wantCode: cli.ExitOK, wantStdout: "is replaced only once",
		},
		{
			name: "no -v shorthand", args: []string{"-v"}, wantCode: cli.ExitUsage,
			wantStderr: "unknown shorthand flag",
		},
		{
			name: "extra argument", args: []string{"validate", "extra"}, wantCode: cli.ExitUsage,
			wantStderr: `unexpected argument "extra"`,
		},
		{
			name: "usage errors point at the command's help", args: []string{"check", "--port", "80"},
			wantCode: cli.ExitUsage, wantStderr: "Run 'ilune check --help'",
		},
		{
			name: "control characters in a flag are escaped", args: []string{"check", "--\x1b[31mx"},
			wantCode: cli.ExitUsage, wantStderr: `\x1b[31mx`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, context.Background(), tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout, tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.wantStdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantStderr)
			}
		})
	}
}

func runCommand(t *testing.T, ctx context.Context, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(ctx, args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// fakeConnector emits what its discover function decides, without any network.
type fakeConnector struct {
	discover func(ctx context.Context, emit sdk.Emitter) error
}

func (f fakeConnector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID: "fake", DisplayName: "Fake", Version: "1.0.0",
		Namespaces:    []string{"fake"},
		SignIn:        sdk.SignIn{AuthMethods: []string{scanconfig.AuthMethodAzure}},
		IdentityKinds: []string{"fake.app"},
		Units: []sdk.UnitKind{
			{ID: "apps", SubScope: "tenant", Required: true, Produces: []record.Type{record.TypeIdentity}},
			{ID: "activity", SubScope: "tenant", Produces: []record.Type{record.TypeUsage}},
		},
		Config: []sdk.ConfigField{{Name: "tenant_id", Required: true}},
	}
}

func (f fakeConnector) Check(context.Context, sdk.Request) ([]sdk.Prediction, error) {
	return []sdk.Prediction{
		{Unit: "apps/tenant", Access: sdk.AccessSufficient},
		{Unit: "activity/tenant", Access: sdk.AccessInsufficient, Detail: "grant AuditLog.Read.All"},
	}, nil
}

func (f fakeConnector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	if req.Config["tenant_id"] != "1111" {
		return errors.New("the entry's tenant was not passed to the connector")
	}
	return f.discover(ctx, emit)
}

func assertAll(statuses map[record.Unit]record.Status) func(context.Context, sdk.Emitter) error {
	return func(_ context.Context, emit sdk.Emitter) error {
		for _, unit := range []record.Unit{"apps/tenant", "activity/tenant"} {
			status, ok := statuses[unit]
			if !ok {
				continue
			}
			assertion := record.Assertion{Unit: unit, Status: status, Reason: "test"}
			if err := emit.Coverage(assertion); err != nil {
				return err
			}
		}
		return emit.Warn(record.Warning{Code: "slow", Message: "the source was slow", Count: 1})
	}
}

// useFake registers the fake connector and a scanner configuration for it, and replaces
// the credential step so no token is requested.
func useFake(t *testing.T, discover func(context.Context, sdk.Emitter) error) string {
	t.Helper()
	return fakeConfig(t, discover, "test")
}

// fakeConfig registers the fake connector and writes a scanner configuration
// with one fake source per key, and replaces the credential step.
func fakeConfig(t *testing.T, discover func(context.Context, sdk.Emitter) error, keys ...string,
) string {
	t.Helper()
	connectors["fake"] = func() sdk.Connector { return fakeConnector{discover: discover} }
	original := newClient
	newClient = func(scanconfig.Source, sdk.SignIn) (*http.Client, error) {
		return http.DefaultClient, nil
	}
	t.Cleanup(func() {
		delete(connectors, "fake")
		newClient = original
	})
	path := filepath.Join(t.TempDir(), "ilune.yaml")
	content := "sources:\n"
	for _, key := range keys {
		// The fake connector fails a scan whose tenant is not 1111. A key that starts with bad gets
		// another tenant, so its scan fails.
		tenant := "1111"
		if strings.HasPrefix(key, "bad") {
			tenant = "9999"
		}
		content += "  " + key + ":\n    integration: fake\n    credential: {type: azure_cli}\n" +
			"    hosts: [source.example]\n    settings: {tenant_id: \"" + tenant + "\"}\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write the scanner configuration: %v", err)
	}
	return path
}

func TestScanExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		statuses map[record.Unit]record.Status
		want     int
	}{
		{"complete with warnings", map[record.Unit]record.Status{
			"apps/tenant": record.StatusComplete, "activity/tenant": record.StatusSkipped,
		}, cli.ExitOK},
		{"partial", map[record.Unit]record.Status{
			"apps/tenant": record.StatusFailed, "activity/tenant": record.StatusComplete,
		}, cli.ExitPartial},
		{"failed", map[record.Unit]record.Status{
			"apps/tenant": record.StatusFailed, "activity/tenant": record.StatusFailed,
		}, cli.ExitFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := useFake(t, assertAll(tt.statuses))
			code, stdout, stderr := runCommand(t, context.Background(),
				"scan", "--source", "test", "--config", config, "--output-dir", "-")
			if code != tt.want {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tt.want, stderr)
			}
			if !strings.Contains(stdout, `"type":"trailer"`) {
				t.Errorf("stdout has no trailer:\n%s", stdout)
			}
			if !strings.Contains(stderr, "warning: slow: the source was slow") {
				t.Errorf("stderr does not report the warning:\n%s", stderr)
			}
			if !strings.Contains(stderr, "Outcome: ") {
				t.Errorf("stderr has no summary:\n%s", stderr)
			}
		})
	}
}

func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	config := useFake(t, func(ctx context.Context, _ sdk.Emitter) error {
		cancel()
		return ctx.Err()
	})
	code, _, stderr := runCommand(t, ctx, "scan", "--source", "test", "--config", config,
		"--output-dir", t.TempDir())
	if code != cli.ExitCancelled {
		t.Errorf("exit code = %d, want %d\nstderr: %s", code, cli.ExitCancelled, stderr)
	}
}

func TestScanWritesAPrivateOutputFile(t *testing.T) {
	complete := map[record.Unit]record.Status{"apps/tenant": record.StatusComplete}
	config := useFake(t, assertAll(complete))
	dir := t.TempDir()
	output := filepath.Join(dir, "test.ndjson")
	// A world-readable file left by something else must end up private.
	err := os.WriteFile(output, []byte("old"), 0o644) //nolint:gosec // G306: on purpose.
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	code, stdout, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--area", "apps", "--output-dir", dir)
	if code != cli.ExitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing when writing to a file", stdout)
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	// Windows has no permission bits. The file takes its folder's access list, as
	// docs/get-started/first-scan.md says.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("output permissions = %v, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(output) //nolint:gosec // G304: a file this test created.
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Contains(string(data), "activity/tenant") || strings.HasPrefix(string(data), "old") {
		t.Errorf("output does not hold just the requested unit:\n%s", data)
	}
}

// A refused scan leaves an earlier scan file as it was. The entry below has no tenant_id, which is
// required, so validation refuses it before the command opens its output.
func TestRefusedScanKeepsTheOutputFile(t *testing.T) {
	useFake(t, assertAll(nil))
	config := filepath.Join(t.TempDir(), "ilune.yaml")
	content := "sources:\n  test:\n    integration: fake\n    credential: {type: azure_cli}\n" +
		"    hosts: [source.example]\n"
	if err := os.WriteFile(config, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	output := filepath.Join(dir, "test.ndjson")
	if err := os.WriteFile(output, []byte("previous scan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCommand(t, context.Background(), "scan", "--source", "test",
		"--config", config, "--output-dir", dir)
	if code != cli.ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, cli.ExitUsage)
	}
	data, err := os.ReadFile(output) //nolint:gosec // G304: a file this test created.
	if err != nil || string(data) != "previous scan\n" {
		t.Errorf("output after a refused scan = %q, %v; want the earlier scan kept", data, err)
	}
}

func TestScanRefusesInvalidUsage(t *testing.T) {
	config := fakeConfig(t, assertAll(nil), "a", "b")
	out := t.TempDir()
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"unknown source", []string{"scan", "-s", "prod"}, `has no source "prod"`},
		{"empty --source", []string{"scan", "-s", ""}, "--source is empty"},
		{"misspelt key beside all", []string{"scan", "-s", "all,prd"}, `has no source "prd"`},
		{"empty source", []string{"scan", "-s", "a,"}, "--source has an empty key"},
		{"missing scanner configuration", []string{
			"scan", "-c", filepath.Join(t.TempDir(), "absent.yaml"),
		}, "read the scanner configuration"},
		{"area with several sources", []string{"scan", "--area", "apps"}, "--area needs exactly one"},
		{"empty --area", []string{"scan", "-s", "a", "--area", ""}, "--area is empty"},
		{"standard output for several sources", []string{"scan", "-o", "-"}, "needs exactly one source"},
		{
			"no such output folder",
			[]string{"scan", "-o", filepath.Join(out, "absent")},
			"create it first",
		},
		{"stray argument", []string{"scan", "extra"}, `unexpected argument "extra"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			if !slices.Contains(args, "-c") {
				args = append(args, "--config", config)
			}
			if !slices.Contains(tt.args, "-o") {
				args = append(args, "-o", out)
			}
			code, stdout, stderr := runCommand(t, context.Background(), args...)
			if code != cli.ExitUsage {
				t.Errorf("exit code = %d, want %d", code, cli.ExitUsage)
			}
			if !strings.Contains(stderr, tt.wantErr) || !strings.Contains(stderr, "Nothing was done") {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantErr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing for a refused scan", stdout)
			}
			assertNoFiles(t, out)
		})
	}
}

// An unknown area refuses the source before its file is opened.
func TestScanRefusesAnUnknownArea(t *testing.T) {
	config := useFake(t, assertAll(nil))
	out := t.TempDir()
	code, _, stderr := runCommand(t, context.Background(), "scan", "-c", config, "-o", out,
		"--area", "mailboxes")
	if code != cli.ExitUsage || !strings.Contains(stderr, `unknown area "mailboxes"`) {
		t.Errorf("exit code %d, stderr %q; want the unit refused", code, stderr)
	}
	assertNoFiles(t, out)
}

// A credential type that the integration does not accept is refused when the file is read, before
// any request.
func TestSourceOfAnotherAuthMethodIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ilune.yaml")
	content := "sources:\n  test:\n    integration: entra\n" +
		"    credential: {type: vault_token, secret_env: ILUNE_TEST_VAULT_TOKEN}\n" +
		"    hosts: [graph.microsoft.com]\n" +
		"    settings: {tenant_id: \"11111111-1111-1111-1111-111111111111\"}\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write the scanner configuration: %v", err)
	}
	code, stdout, stderr := runCommand(t, context.Background(),
		"scan", "--source", "test", "--config", path, "--output-dir", t.TempDir())
	want := `sources.test.credential.type "vault_token" cannot sign in to integration "entra"`
	if code != cli.ExitUsage || !strings.Contains(stderr, want) || stdout != "" {
		t.Errorf("exit code %d, stderr %q; want the source refused before scanning", code, stderr)
	}
}

func TestCheck(t *testing.T) {
	config := useFake(t, assertAll(nil))
	code, stdout, _ := runCommand(t, context.Background(),
		"check", "--source", "test", "--config", config)
	if code != cli.ExitOK {
		t.Fatalf("exit code = %d", code)
	}
	if !strings.Contains(stdout, "activity/tenant") || !strings.Contains(stdout, "insufficient") {
		t.Errorf("stdout = %q, want each unit's prediction", stdout)
	}
}

// failingWriter accepts writes until one holds the trailer, as when a disk fills
// at the end of a scan.
type failingWriter struct{ bytes.Buffer }

func (w *failingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"type":"trailer"`)) {
		return 0, errors.New("no space left on device")
	}
	return w.Buffer.Write(p)
}

// A stream that could not be written in full must not exit 0, or automation
// would import a truncated file.
func TestScanFailsWhenTheStreamCannotBeWritten(t *testing.T) {
	complete := map[record.Unit]record.Status{
		"apps/tenant": record.StatusComplete, "activity/tenant": record.StatusComplete,
	}
	config := useFake(t, assertAll(complete))
	var stderr bytes.Buffer
	code := run(context.Background(),
		[]string{"scan", "--source", "test", "--config", config, "--output-dir", "-"},
		&failingWriter{}, &stderr)
	if code != cli.ExitFailed {
		t.Errorf("exit code = %d, want %d\nstderr: %s", code, cli.ExitFailed, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no space left on device") {
		t.Errorf("stderr does not name the write failure:\n%s", stderr.String())
	}
}

// A write that fails part-way leaves the earlier file untouched and no
// temporary file behind.
func TestFailedWriteKeepsTheEarlierOutputFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.ndjson")
	if err := os.WriteFile(path, []byte("previous scan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := openOutput(path, nil)
	if err != nil {
		t.Fatalf("openOutput: %v", err)
	}
	if _, err := out.Write([]byte(`{"type":"header"}` + "\n")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	out.w = &failingWriter{}
	if _, err := out.Write([]byte(`{"type":"trailer"}` + "\n")); err == nil {
		t.Fatal("the failing write succeeded")
	}
	if err := out.finish(); err == nil {
		t.Error("finish reported success after a failed write")
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: a file this test created.
	if err != nil || string(data) != "previous scan\n" {
		t.Errorf("output after a failed write = %q, %v; want the earlier scan kept", data, err)
	}
	assertOnlyFile(t, dir, "scan.ndjson")
}

// A connector failure still produces a whole stream, trailer included. It replaces the earlier
// file, so that the failed run can be imported, and the scan exits 1.
func TestFailedScanWithACompleteStreamReplacesTheFile(t *testing.T) {
	config := useFake(t, func(context.Context, sdk.Emitter) error {
		return errors.New("source unreachable")
	})
	dir := t.TempDir()
	output := filepath.Join(dir, "test.ndjson")
	if err := os.WriteFile(output, []byte("previous scan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--output-dir", dir)
	if code != cli.ExitFailed {
		t.Fatalf("exit code = %d, want %d\nstderr: %s", code, cli.ExitFailed, stderr)
	}
	data, err := os.ReadFile(output) //nolint:gosec // G304: a file this test created.
	if err != nil || !strings.Contains(string(data), `"type":"trailer"`) {
		t.Errorf("output = %q, %v; want the failed run's whole stream", data, err)
	}
	assertOnlyFile(t, dir, "test.ndjson")
}

func assertOnlyFile(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("directory holds %v, want only %s", names, name)
	}
}

// Finishing the output file can fail after every record was written, here
// because its folder became read-only during the scan. The scan must not
// report success, and the earlier file stays.
func TestScanFailsWhenTheOutputCannotBeFinished(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no folder permission bits to take away")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permission bits")
	}
	dir := t.TempDir()
	output := filepath.Join(dir, "test.ndjson")
	if err := os.WriteFile(output, []byte("previous scan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// G302: restoring the test's own folder.
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // see above
	complete := map[record.Unit]record.Status{"apps/tenant": record.StatusComplete}
	config := useFake(t, func(ctx context.Context, emit sdk.Emitter) error {
		if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: read-only on purpose.
			return err
		}
		return assertAll(complete)(ctx, emit)
	})
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--area", "apps", "--output-dir", dir)
	if code != cli.ExitFailed {
		t.Errorf("exit code = %d, want %d\nstderr: %s", code, cli.ExitFailed, stderr)
	}
	data, err := os.ReadFile(output) //nolint:gosec // G304: a file this test created.
	if err != nil || string(data) != "previous scan\n" {
		t.Errorf("output = %q, %v; want the earlier scan kept", data, err)
	}
}

func TestScanRefusesADirectoryAsOutput(t *testing.T) {
	config := useFake(t, assertAll(nil))
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "test.ndjson"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--output-dir", dir)
	if code != cli.ExitUsage || !strings.Contains(stderr, "is a directory") {
		t.Errorf("exit code = %d, stderr = %s; want a usage error naming the directory", code, stderr)
	}
	assertOnlyFile(t, dir, "test.ndjson")
}

// If a source's output path leads to a device such as /dev/null, the scan is refused and the
// message suggests --output-dir -. Renaming the new file over that path would replace it.
func TestScanRefusesADeviceAsOutput(t *testing.T) {
	config := useFake(t, assertAll(nil))
	dir := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(dir, "test.ndjson")); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--output-dir", dir)
	if code != cli.ExitUsage || !strings.Contains(stderr, "is not a regular file") ||
		!strings.Contains(stderr, "--output-dir - > ") {
		t.Errorf("exit code = %d, stderr = %s; want a usage error pointing to --output-dir -",
			code, stderr)
	}
}

func assertNoFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("directory %s holds %d entries (%v), want none", dir, len(entries), err)
	}
}

// fanoutFake has one static unit and one fan-out kind.
type fanoutFake struct{ fakeConnector }

func (fanoutFake) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID: "fanout", Units: []sdk.UnitKind{
			{ID: "subscriptions", SubScope: "tenant"},
			{ID: "secrets", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions"},
		},
	}
}

func TestUnitsNameFanoutKindsAndInstances(t *testing.T) {
	got, err := scope(fanoutFake{}, "subscriptions, secrets, secrets/ABC-1")
	if err != nil {
		t.Fatalf("scope: %v", err)
	}
	want := []record.Unit{"subscriptions/tenant", "secrets/*", "secrets/abc-1"}
	if !slices.Equal(got, want) {
		t.Errorf("scope = %v, want %v", got, want)
	}
	if _, err := scope(fanoutFake{}, "subscriptions/other"); err == nil {
		t.Error("an instance of a kind that does not fan out was accepted")
	}
	for _, bad := range []string{"secrets/", "secrets/a/b"} {
		if _, err := scope(fanoutFake{}, bad); err == nil {
			t.Errorf("--area %q was accepted", bad)
		}
	}
}
