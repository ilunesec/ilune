package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

// WebConfig tells the web app which identity provider to use.
type WebConfig struct {
	Issuer   string
	ClientID string
}

// WebApp serves the web app from dir. A path that is not a file is a page in
// the app, so it returns index.html. A missing file with an extension, such as
// an old asset, returns 404. config.json is generated, so the build has no
// deployment settings.
func WebApp(dir string, config WebConfig) (http.Handler, error) {
	root := os.DirFS(dir)
	index, err := fs.ReadFile(root, "index.html")
	if err != nil {
		return nil, fmt.Errorf("web UI directory %s: %w (set ILUNE_WEB_DIR to a built web/dist)",
			dir, err)
	}
	settings, err := json.Marshal(map[string]any{
		"apiBase": "",
		"oidc":    map[string]string{"issuer": config.Issuer, "clientId": config.ClientID},
	})
	if err != nil {
		return nil, fmt.Errorf("encode web UI settings: %w", err)
	}
	policy, err := contentPolicy(config.Issuer)
	if err != nil {
		return nil, err
	}
	return &webHandler{
		root: root, files: http.FileServerFS(root), index: index, settings: settings,
		policy: policy,
	}, nil
}

type webHandler struct {
	root     fs.FS
	files    http.Handler
	index    []byte
	settings []byte
	policy   string
}

func (h *webHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	header := w.Header()
	header.Set("Content-Security-Policy", h.policy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	// A failed write means the client has gone.
	switch {
	case name == "config.json":
		header.Set("Content-Type", "application/json")
		header.Set("Cache-Control", "no-store")
		_, _ = w.Write(h.settings) //nolint:gosec // G705: fixed settings, not request data.
	case h.isRoute(name):
		header.Set("Content-Type", "text/html; charset=utf-8")
		header.Set("Cache-Control", "no-cache")
		_, _ = w.Write(h.index) //nolint:gosec // G705: the build's own page, not request data.
	default:
		if strings.HasPrefix(name, "assets/") {
			header.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		h.files.ServeHTTP(w, r)
	}
}

func (h *webHandler) isRoute(name string) bool {
	if name == "" || name == "index.html" {
		return true
	}
	info, err := fs.Stat(h.root, name)
	return path.Ext(name) == "" && (err != nil || info.IsDir())
}

// The app may only load its own files and connect to its own server and the
// identity provider.
func contentPolicy(issuer string) (string, error) {
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("OIDC issuer %q is not an absolute URL", issuer)
	}
	provider := parsed.Scheme + "://" + parsed.Host
	return "default-src 'self'; connect-src 'self' " + provider + "; img-src 'self' data:; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", nil
}
