package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/server"
)

const indexPage = "<!doctype html><title>Ilune</title>"

// webServer serves a small web app through the whole server, to check that the
// API routes come first.
func webServer(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", indexPage)
	write("assets/app-1234.js", "console.log(1)")
	write("config.json", `{"apiBase":"http://stale.example.test"}`)
	web, err := server.WebApp(dir, server.WebConfig{
		Issuer: "https://login.example.test/tenant/v2.0", ClientID: "ilune-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	return mustNew(t, server.Config{Web: web})
}

func getPath(t *testing.T, handler http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestWebAppRoutesGetTheApp(t *testing.T) {
	handler := webServer(t)
	for _, path := range []string{"/", "/index.html", "/objects/42", "/auth/callback?code=x"} {
		response := getPath(t, handler, path)
		if response.Code != http.StatusOK || response.Body.String() != indexPage {
			t.Errorf("GET %s: %d %q, want the app's index page", path, response.Code,
				response.Body.String())
		}
		if response.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("GET %s: the index page may be cached", path)
		}
	}
}

func TestWebAppServesAssetsAndRefusesMissingOnes(t *testing.T) {
	handler := webServer(t)
	asset := getPath(t, handler, "/assets/app-1234.js")
	if asset.Code != http.StatusOK || asset.Body.String() != "console.log(1)" {
		t.Errorf("asset: %d %q", asset.Code, asset.Body.String())
	}
	if !strings.Contains(asset.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("a hashed asset is not cached as immutable: %q", asset.Header().Get("Cache-Control"))
	}
	if missing := getPath(t, handler, "/assets/gone-5678.js"); missing.Code != http.StatusNotFound {
		t.Errorf("a missing asset answered %d, want 404", missing.Code)
	}
	escape := getPath(t, handler, "/../../etc/passwd")
	location := escape.Header().Get("Location")
	if escape.Code != http.StatusTemporaryRedirect || location != "/etc/passwd" {
		t.Errorf("a path outside the build answered %d %q", escape.Code, escape.Body.String())
	}
	if inside := getPath(t, handler, "/etc/passwd"); inside.Body.String() != indexPage {
		t.Errorf("/etc/passwd was not treated as an app route: %q", inside.Body.String())
	}
}

func TestWebAppConfigComesFromTheControlPlane(t *testing.T) {
	response := getPath(t, webServer(t), "/config.json")
	var config struct {
		APIBase string `json:"apiBase"`
		OIDC    struct {
			Issuer   string `json:"issuer"`
			ClientID string `json:"clientId"`
		} `json:"oidc"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil {
		t.Fatalf("config.json: %v: %s", err, response.Body.String())
	}
	if config.APIBase != "" || config.OIDC.Issuer != "https://login.example.test/tenant/v2.0" ||
		config.OIDC.ClientID != "ilune-web" {
		t.Errorf("config.json = %+v, want the control plane's own settings", config)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Error("config.json may be cached")
	}
}

func TestWebAppPolicyAllowsOnlySelfAndTheIssuer(t *testing.T) {
	header := getPath(t, webServer(t), "/").Header()
	// Browsers that ignore frame-ancestors read this header instead.
	if got := header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	policy := header.Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'", "connect-src 'self' https://login.example.test;",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("policy %q lacks %q", policy, want)
		}
	}
}

// The container image puts the third-party license texts in the web UI's folder. They are read
// without signing in.
func TestWebAppServesTheLicenseTexts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", indexPage)
	web, err := server.WebApp(dir, server.WebConfig{
		Issuer: "https://idp.example.test", ClientID: "ilune-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := mustNew(t, server.Config{Web: web})
	// A web UI built without the image has no file. The answer must not be the app's page.
	missing := getPath(t, handler, "/licenses.txt")
	if missing.Code != http.StatusNotFound || strings.Contains(missing.Body.String(), indexPage) {
		t.Errorf("without the file: %d %q, want 404", missing.Code, missing.Body.String())
	}
	write("licenses.txt", "Third-party licenses\n")
	response := getPath(t, handler, "/licenses.txt")
	if response.Code != http.StatusOK || response.Body.String() != "Third-party licenses\n" {
		t.Errorf("GET /licenses.txt: %d %q", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
}

func TestAPIRoutesWinOverTheWebApp(t *testing.T) {
	handler := webServer(t)
	if response := getPath(t, handler, "/healthz"); strings.TrimSpace(response.Body.String()) != "ok" {
		t.Errorf("/healthz answered %q", response.Body.String())
	}
	contract := getPath(t, handler, "/api/v1/openapi.yaml")
	if contract.Header().Get("Content-Type") != "application/yaml" {
		t.Errorf("the API contract was answered by the web UI: %q", contract.Body.String()[:20])
	}
}

func TestWebAppNeedsABuild(t *testing.T) {
	_, err := server.WebApp(t.TempDir(), server.WebConfig{Issuer: "https://idp.example.test"})
	if err == nil || !strings.Contains(err.Error(), "ILUNE_WEB_DIR") {
		t.Errorf("an empty directory gave %v, want an error naming ILUNE_WEB_DIR", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(indexPage), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := server.WebApp(dir, server.WebConfig{Issuer: "not a url"}); err == nil {
		t.Error("a relative issuer was accepted")
	}
}
