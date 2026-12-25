package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
)

const validConfig = `sources:
  prod-entra:
    integration: "entra"
    credential: {type: "azure_cli"}
    hosts: ["graph.microsoft.com"]
    settings: {tenant_id: "11111111-1111-1111-1111-111111111111"}
    env: "production"
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ilune.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write the scanner configuration: %v", err)
	}
	return path
}

func TestValidate(t *testing.T) {
	warning := strings.Replace(validConfig, "    env: \"production\"\n", "", 1)
	invalid := strings.Replace(validConfig, "credential:", "credentail:", 1)
	tests := []struct {
		name, content string
		code          int
		want          []string
	}{
		{"valid", validConfig, cli.ExitOK, []string{"ilune.yaml is valid.\n"}},
		{"valid with a warning", warning, cli.ExitOK, []string{
			"ilune.yaml:2:3: warning: sources.prod-entra has no env",
			"ilune.yaml is valid, with 1 warning.\n",
		}},
		{"invalid", invalid, cli.ExitUsage, []string{
			"ilune.yaml:2:3: error: sources.prod-entra needs credential",
			`ilune.yaml:4:5: error: sources.prod-entra has no key "credentail"; ` +
				`did you mean "credential"?`,
			"ilune.yaml is not valid: 2 errors.\n",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, context.Background(),
				"validate", "--config", writeConfig(t, tt.content))
			if code != tt.code || stderr != "" {
				t.Errorf("exit code = %d, stderr %q; want %d and nothing", code, stderr, tt.code)
			}
			for _, want := range tt.want {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout lacks %q:\n%s", want, stdout)
				}
			}
		})
	}
}

func TestValidateJSON(t *testing.T) {
	path := writeConfig(t, strings.Replace(validConfig, `"production"`, `"qa"`, 1))
	code, stdout, _ := runCommand(t, context.Background(), "validate", "-c", path, "--json")
	var result struct {
		File     string               `json:"file"`
		Valid    bool                 `json:"valid"`
		Problems []scanconfig.Problem `json:"problems"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if code != cli.ExitUsage || result.Valid || result.File != path || len(result.Problems) != 1 ||
		result.Problems[0].Line != 7 || result.Problems[0].Severity != scanconfig.SeverityError {
		t.Errorf("exit code %d, result %+v; want one error on line 7", code, result)
	}
}

func TestValidateReadsStandardInputAndTheEnvironment(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := validate("-", false, strings.NewReader(validConfig), &stdout, &stderr)
	if code != cli.ExitOK || stdout.String() != "<stdin> is valid.\n" {
		t.Errorf("exit code %d, stdout %q, stderr %q; want <stdin> valid", code, stdout.String(),
			stderr.String())
	}
	t.Setenv(scanconfig.Variable, writeConfig(t, validConfig))
	code, out, _ := runCommand(t, context.Background(), "validate")
	if code != cli.ExitOK || !strings.HasSuffix(out, "ilune.yaml is valid.\n") {
		t.Errorf("exit code %d, stdout %q; want the file ILUNE_CONFIG names checked", code, out)
	}
}

func TestValidateMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.yaml")
	code, stdout, stderr := runCommand(t, context.Background(), "validate", "--config", path)
	if code != cli.ExitUsage || stdout != "" ||
		!strings.HasPrefix(stderr, "ilune validate: there is no scanner configuration at "+path) {
		t.Errorf("exit code %d, stdout %q, stderr %q; want the missing file named", code, stdout,
			stderr)
	}
}

// --json answers in JSON even when the file cannot be read.
func TestValidateJSONMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.yaml")
	code, stdout, stderr := runCommand(t, context.Background(), "validate", "--json", "-c", path)
	var result struct {
		Valid    bool                 `json:"valid"`
		Problems []scanconfig.Problem `json:"problems"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if code != cli.ExitUsage || stderr != "" || result.Valid || len(result.Problems) != 1 ||
		!strings.Contains(result.Problems[0].Message, "there is no scanner configuration") {
		t.Errorf("exit code %d, stderr %q, result %+v; want the missing file as a problem", code,
			stderr, result)
	}
}
