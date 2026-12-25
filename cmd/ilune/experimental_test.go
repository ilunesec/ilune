//go:build !experimental

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

// A scan file from a build with the experimental tag reaches a release build.
func TestUploadExplainsAFileOfAnExperimentalIntegration(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !listSources(w, r) {
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(api.Close)
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	path := filepath.Join(t.TempDir(), "scan.ndjson")
	header := strings.Replace(fakeHeader, `"id":"fake"`, `"id":"vault"`, 1)
	if err := os.WriteFile(path, []byte(header), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCommand(t, t.Context(), "upload", "--server", api.URL, path)
	if code != cli.ExitUsage || !strings.Contains(stderr, `"vault" is experimental`) {
		t.Errorf("exit %d, %q; want the file refused as experimental", code, stderr)
	}
}
