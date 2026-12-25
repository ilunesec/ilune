package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/server"
)

func webConfig(dir string) serveConfig {
	return serveConfig{
		webDir: dir,
		oidc:   access.OIDCConfig{Issuer: "http://127.0.0.1:15556/dex", Audience: "ilune-web"},
	}
}

func getRoot(t *testing.T, handler http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestControlPlaneServesTheWebUIFromIluneWebDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<title>Ilune</title>"),
		0o600); err != nil {
		t.Fatal(err)
	}
	handler, err := controlPlaneHandler(webConfig(dir), server.Config{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if response := getRoot(t, handler); response.Body.String() != "<title>Ilune</title>" {
		t.Errorf("GET / answered %d %q, want the web UI", response.Code, response.Body.String())
	}
}

func TestControlPlaneWithoutIluneWebDirHasNoWebUI(t *testing.T) {
	handler, err := controlPlaneHandler(webConfig(""), server.Config{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if response := getRoot(t, handler); response.Code != http.StatusNotFound {
		t.Errorf("GET / answered %d, want 404 when the UI is hosted elsewhere", response.Code)
	}
}

func TestControlPlaneRefusesAWebDirWithoutABuild(t *testing.T) {
	_, err := controlPlaneHandler(webConfig(t.TempDir()), server.Config{Logger: quietLogger()})
	if err == nil || !strings.Contains(err.Error(), "ILUNE_WEB_DIR") {
		t.Errorf("error = %v, want one naming ILUNE_WEB_DIR", err)
	}
}
