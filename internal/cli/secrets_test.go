package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func secretFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSecretFromEnvironment(t *testing.T) {
	tests := []struct {
		name, value, file, want, wantErr string
		noFile                           bool
	}{
		{name: "variable", value: "s3cret", want: "s3cret"},
		{name: "file", file: "s3cret", want: "s3cret"},
		{name: "file with a line break", file: "s3cret\n", want: "s3cret"},
		{name: "file with a Windows line break", file: "s3cret\r\n", want: "s3cret"},
		{name: "neither", want: ""},
		{
			name: "both", value: "a", file: "b",
			wantErr: "set ILUNE_TEST_SECRET or ILUNE_TEST_SECRET_FILE, not both",
		},
		{name: "empty file", file: "\n", wantErr: "is empty"},
		{name: "two lines", file: "a\nb\n", wantErr: "holds more than one line"},
		{name: "missing file", noFile: true, wantErr: "ILUNE_TEST_SECRET_FILE names no file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ILUNE_TEST_SECRET", tt.value)
			t.Setenv("ILUNE_TEST_SECRET_FILE", "")
			switch {
			case tt.noFile:
				t.Setenv("ILUNE_TEST_SECRET_FILE", filepath.Join(t.TempDir(), "missing"))
			case tt.file != "":
				t.Setenv("ILUNE_TEST_SECRET_FILE", secretFile(t, tt.file))
			}
			got, err := SecretFromEnvironment("ILUNE_TEST_SECRET")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestSecretFileIsTrimmedAndBounded(t *testing.T) {
	got, err := ReadSecretFile(secretFile(t, "\ufeffilune_abc \t\r\n"), "test")
	if err != nil || got != "ilune_abc" {
		t.Errorf("got %q, %v; want ilune_abc", got, err)
	}
	big := secretFile(t, strings.Repeat("x", maxSecretFile+1))
	if _, err := ReadSecretFile(big, "test"); err == nil || !strings.Contains(err.Error(), "KiB") {
		t.Errorf("oversized file: err = %v", err)
	}
}

// Someone may pass the token where the path belongs.
func TestSecretFileErrorsDoNotRepeatThePath(t *testing.T) {
	_, err := ReadSecretFile("ilune_s3cret-token-value", "-token-file")
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("err = %v; want an error that does not repeat the path", err)
	}
}

func TestSecretVariablesAreTrimmed(t *testing.T) {
	t.Setenv("ILUNE_TEST_SECRET", "  \t")
	t.Setenv("ILUNE_TEST_SECRET_FILE", " \n")
	if got, err := SecretFromEnvironment("ILUNE_TEST_SECRET"); got != "" || err != nil {
		t.Errorf("got %q, %v; want an unset secret", got, err)
	}
	t.Setenv("ILUNE_TEST_SECRET_FILE", secretFile(t, "s3cret")+"\n")
	if got, err := SecretFromEnvironment("ILUNE_TEST_SECRET"); got != "s3cret" || err != nil {
		t.Errorf("path with a trailing line break: got %q, %v", got, err)
	}
}
