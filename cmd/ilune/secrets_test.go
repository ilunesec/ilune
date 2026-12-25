package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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

// tokenServer answers the source list only to the token it expects.
func tokenServer(t *testing.T, want string) string {
	t.Helper()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(api.Close)
	return api.URL
}

// The upload reaches the server with the token, wherever it was given. The server lists no sources,
// so a run with the right token ends with no source found for the file.
func TestUploadReadsTheTokenFromAFile(t *testing.T) {
	scan := headerFile(t)
	tests := []struct {
		name, variable, variableFile, flagFile string
	}{
		{name: "token-file flag", flagFile: "from-flag"},
		{name: "ILUNE_TOKEN_FILE", variableFile: "from-variable-file"},
		{
			name: "the flag wins over the environment", variable: "from-variable",
			flagFile: "from-flag",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.flagFile
			if want == "" {
				want = tt.variableFile
			}
			address := tokenServer(t, want)
			t.Setenv(tokenVariable, tt.variable)
			t.Setenv(tokenVariable+cli.FileSuffix, "")
			if tt.variableFile != "" {
				t.Setenv(tokenVariable+cli.FileSuffix, secretFile(t, tt.variableFile+"\n"))
			}
			args := []string{"upload", "--server", address}
			if tt.flagFile != "" {
				args = append(args, "--token-file", secretFile(t, tt.flagFile))
			}
			_, _, stderr := runCommand(t, context.Background(), append(args, scan)...)
			if !strings.Contains(stderr, "no source in Ilune") {
				t.Errorf("stderr = %q, want the server to accept the token", stderr)
			}
		})
	}
}

// The names are written out, not taken from tokenVariable, because they are what people set. A
// pipeline or the Compose scanner breaks if they change.
func TestUploadReadsTheTokenFromIluneToken(t *testing.T) {
	scan := headerFile(t)
	tests := []struct{ name, variable, file string }{
		{name: "ILUNE_TOKEN", variable: "from-variable"},
		{name: "ILUNE_TOKEN_FILE", file: "from-file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ILUNE_TOKEN", tt.variable)
			t.Setenv("ILUNE_TOKEN_FILE", "")
			if tt.file != "" {
				t.Setenv("ILUNE_TOKEN_FILE", secretFile(t, tt.file+"\n"))
			}
			_, _, stderr := runCommand(t, context.Background(), "upload", "--server",
				tokenServer(t, tt.variable+tt.file), scan)
			if !strings.Contains(stderr, "no source in Ilune") {
				t.Errorf("stderr = %q, want the server to accept the token", stderr)
			}
		})
	}
}

func TestUploadWithoutATokenNamesIluneToken(t *testing.T) {
	t.Setenv("ILUNE_TOKEN", "")
	t.Setenv("ILUNE_TOKEN_FILE", "")
	code, _, stderr := runCommand(t, context.Background(), "upload", "--server",
		"https://ilune.example.com", headerFile(t))
	want := "set ILUNE_TOKEN to the token, or ILUNE_TOKEN_FILE to a file holding it"
	if code != cli.ExitUsage || !strings.Contains(stderr, want) {
		t.Errorf("exit %d, stderr %q; want it to contain %q", code, stderr, want)
	}
}

// With a scanner configuration, the token comes only from the variable that server.token names. An
// error that named ILUNE_TOKEN would make the user set a variable that upload never reads.
func TestUploadWithoutATokenNamesTheConfiguredVariable(t *testing.T) {
	t.Setenv(serverVariable, "")
	t.Setenv("CI_ILUNE_SECRET", "")
	t.Setenv("CI_ILUNE_SECRET"+cli.FileSuffix, "")
	t.Setenv(tokenVariable, "TOKEN-VALUE-MUST-NOT-APPEAR")
	config := writeConfig(t, "server:\n  url: https://ilune.example.com\n"+
		"  token: \"${CI_ILUNE_SECRET}\"\nsources:\n  test:\n    integration: fake\n"+
		"    credential: {type: azure_cli}\n    hosts: [source.example]\n"+
		"    settings: {tenant_id: \"1111\"}\n")
	code, _, stderr := runCommand(t, context.Background(), "upload", "--config", config,
		headerFile(t))
	want := "set CI_ILUNE_SECRET, the variable server.token names, to the token, or " +
		"CI_ILUNE_SECRET_FILE to a file holding it"
	if code != cli.ExitUsage || !strings.Contains(stderr, want) ||
		strings.Contains(stderr, tokenVariable) {
		t.Errorf("exit %d, stderr %q; want it to contain %q and not name %s",
			code, stderr, want, tokenVariable)
	}
}

func TestUploadRefusesATokenInBothVariables(t *testing.T) {
	t.Setenv(tokenVariable, "a")
	t.Setenv(tokenVariable+cli.FileSuffix, secretFile(t, "b"))
	code, _, stderr := runCommand(t, context.Background(), "upload", "--server",
		"https://ilune.example.com", secretFile(t, "{}"))
	if code != cli.ExitUsage || !strings.Contains(stderr, "not both") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

// An empty --token-file, such as from an unset "$TOKEN_PATH", is refused. It must not let the token
// from the environment through.
func TestUploadRefusesAnEmptyTokenFileFlag(t *testing.T) {
	t.Setenv(tokenVariable, "from-variable")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	code, _, stderr := runCommand(t, context.Background(), "upload", "--server",
		"https://ilune.example.com", "--token-file", "", secretFile(t, "{}"))
	if code != cli.ExitUsage || !strings.Contains(stderr, "--token-file is empty") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}
