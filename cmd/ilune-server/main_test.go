package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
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
		{name: "help", args: []string{"--help"}, wantCode: cli.ExitOK, wantStdout: "--listen string"},
		{
			name: "unknown command", args: []string{"frobnicate"}, wantCode: cli.ExitUsage,
			wantStderr: `unknown command "frobnicate"`,
		},
		{
			name: "unknown flag", args: []string{"healthcheck", "--nope"}, wantCode: cli.ExitUsage,
			wantStderr: "unknown flag: --nope",
		},
		{
			name: "no -v shorthand", args: []string{"-v"}, wantCode: cli.ExitUsage,
			wantStderr: "unknown shorthand flag",
		},
		{
			name: "extra argument", args: []string{"healthcheck", "extra"}, wantCode: cli.ExitUsage,
			wantStderr: `unexpected argument "extra"`,
		},
		{
			name: "usage errors point at the command's help", args: []string{"--port", "80"},
			wantCode: cli.ExitUsage, wantStderr: "Run 'ilune-server --help'",
		},
		{
			name: "control characters in a flag are escaped", args: []string{"--\x1b[31mx"},
			wantCode: cli.ExitUsage, wantStderr: `\x1b[31mx`,
		},
		{
			name: "empty source", args: []string{"import", "--source=", "scan.ndjson"},
			wantCode: cli.ExitUsage, wantStderr: "--source is empty",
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

func TestServeNeedsADatabase(t *testing.T) {
	t.Setenv("ILUNE_DATABASE_URL", "")
	t.Setenv("ILUNE_DATABASE_URL_FILE", "")
	code, _, stderr := runCommand(t, context.Background())
	if code != cli.ExitUsage || !strings.Contains(stderr, "ILUNE_DATABASE_URL") {
		t.Errorf("exit code %d, stderr %q; want a usage error naming ILUNE_DATABASE_URL", code, stderr)
	}
}

func TestServeRejectsUnknownFlags(t *testing.T) {
	code, _, _ := runCommand(t, context.Background(), "--port", "80")
	if code != cli.ExitUsage {
		t.Errorf("exit code = %d, want %d", code, cli.ExitUsage)
	}
}

func TestImportRefusesInvalidUsage(t *testing.T) {
	t.Setenv("ILUNE_DATABASE_URL", "postgres://unused")
	t.Setenv("ILUNE_DATABASE_URL_FILE", "")
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no source", []string{"import", "scan.ndjson"}, `required flag(s) "source" not set`},
		{"no file", []string{"import", "--source", "c"}, "accepts 1 arg(s), received 0"},
		{
			"missing file",
			// The operating system's wording differs, so match the file name.
			[]string{"import", "--source", "c", filepath.Join(t.TempDir(), "absent")},
			"absent",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCommand(t, context.Background(), tt.args...)
			if code != cli.ExitUsage || !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("exit %d, stderr %q; want a usage error containing %q", code, stderr, tt.wantErr)
			}
		})
	}
}

// An import lists the fan-out instances that the source did not list this time, and says that their
// records were kept.
func TestImportReportsUnseenInstances(t *testing.T) {
	out := describeImport(ingest.Result{
		Outcome: record.OutcomeComplete, Unseen: []record.Unit{"secrets/sub-b", "vaults/sub-b"},
	})
	if !strings.Contains(out, "secrets/sub-b") || !strings.Contains(out, "kept") {
		t.Errorf("describeImport = %q, want the unseen units and that their records were kept", out)
	}
}

// If the records of an unseen instance were marked absent, the import lists it under that heading,
// not with the kept ones.
func TestImportReportsAbsentInstances(t *testing.T) {
	out := describeImport(ingest.Result{
		Outcome: record.OutcomeComplete, Unseen: []record.Unit{"secrets/sub-b", "secrets/vault-a"},
		UnseenAbsent: []record.Unit{"secrets/vault-a"},
	})
	want := "kept:\n  secrets/sub-b\nNo longer listed, by a source that lists these until they " +
		"are deleted or moved out of view; their records were marked absent:\n  secrets/vault-a\n"
	if !strings.Contains(out, want) {
		t.Errorf("describeImport = %q, want sub-b kept and vault-a marked absent", out)
	}
}

// An import lists the unseen instances that the deletion threshold held, and the flag that retires
// them.
func TestImportReportsHeldInstances(t *testing.T) {
	out := describeImport(ingest.Result{
		Outcome: record.OutcomeComplete, Unseen: []record.Unit{"secrets/sub-b"},
		UnseenHeld: []record.Unit{"secrets/sub-b"},
	})
	if !strings.Contains(out, "--override-deletion-threshold retires them:\n  secrets/sub-b\n") {
		t.Errorf("describeImport = %q, want sub-b under the held notice", out)
	}
	if out := describeImport(ingest.Result{Unseen: []record.Unit{"secrets/sub-b"}}); strings.Contains(
		out, "deletion threshold") {
		t.Errorf("describeImport = %q, want no held instances", out)
	}
}

// Text from a scan file must not add output lines or control the terminal.
func TestImportOutputEscapesSourceText(t *testing.T) {
	out := describeImport(ingest.Result{Problem: "bad\nRun forged: complete.\x1b[2K"})
	if strings.Contains(out, "\nRun forged") || strings.Contains(out, "\x1b") {
		t.Errorf("describeImport = %q carries the source's control characters", out)
	}
}
