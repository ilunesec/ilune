// Package server is the control plane's HTTP server.
//
// A request is checked in three steps: cross-origin rules for browsers, the
// bearer token for everything under /api/v1/, then whether the caller may call
// the operation. Errors are turned into RFC 9457 problem responses in one
// place.
package server

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/api"
	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/signin"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/sdk"
)

const (
	readyTimeout = 2 * time.Second
	// Largest request body, except uploads.
	maxBodyBytes = 1 << 20
	apiBase      = "/api/v1"
)

// WriteTimeout is how long the HTTP server may take to answer a request other
// than an upload.
const WriteTimeout = 2 * time.Minute

// databaseLimit is the time limit for each database statement, and 1.5 times
// this for a transaction. It is half of WriteTimeout, so there is still time to
// roll back and reply. Uploads have no such limit.
const databaseLimit = WriteTimeout / 2

// Database is what the server needs from storage.
type Database interface {
	Ping(ctx context.Context) error
	Health(ctx context.Context) (store.DatabaseHealth, error)
}

// Config configures the server.
type Config struct {
	Database Database
	Access   *access.Service
	// Ingest stores uploaded scan files.
	Ingest *ingest.Service
	// Metadata of the built-in connectors.
	Connectors []sdk.Metadata
	// Other browser origins that may call the API, such as
	// https://ilune.example.com.
	AllowedOrigins []string
	// Proxies whose X-Forwarded-For header is trusted.
	TrustedProxies []netip.Prefix
	// SignIn manages sign-in providers in Dex. It is nil if another identity
	// provider is used.
	SignIn *signin.Service
	// RequireTOTP says whether local accounts need a one-time code. Dex
	// enforces it.
	RequireTOTP bool
	// Web serves the web app on all other paths.
	Web    http.Handler
	Logger *slog.Logger
	// Version details for GET /api/v1/health.
	Build Build
}

// Build is the version of the program. Commit and CommitDate may be empty.
type Build struct {
	Version    string
	Commit     string
	CommitDate string
}

// An unknown version is shown as "dev". Unknown commit details are left out.
func (b Build) health() *apiserver.BuildHealth {
	health := &apiserver.BuildHealth{Version: cmp.Or(b.Version, "dev")}
	if b.Commit != "" {
		health.Commit = &b.Commit
	}
	if b.CommitDate != "" {
		health.CommitDate = &b.CommitDate
	}
	return health
}

// New returns the control plane's HTTP handler.
//
//   - GET /healthz answers while the process runs.
//   - GET /readyz answers only while the database does.
//   - GET /api/v1/openapi.yaml serves the API contract.
//   - All other paths under /api/v1/ need a bearer token.
//   - Other paths go to the web app, if configured.
//
// New fails if roles cannot be read from the API contract, because then only
// administrators could use the API.
func New(config Config) (http.Handler, error) {
	return newHandler(config, api.OpenAPI)
}

func newHandler(config Config, contract []byte) (http.Handler, error) {
	operations, err := operationsByRoute(contract)
	if err != nil {
		return nil, fmt.Errorf("map the API contract's routes to roles: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeText(w, http.StatusOK, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := config.Database.Ping(ctx); err != nil {
			writeText(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		writeText(w, http.StatusOK, "ready")
	})
	mux.HandleFunc("GET "+apiBase+"/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(api.OpenAPI)
	})

	h := &handlers{
		access: config.Access, ingest: config.Ingest, database: config.Database,
		connectorList: config.Connectors, trustedProxies: config.TrustedProxies,
		signIn: config.SignIn, requireTOTP: config.RequireTOTP,
		connectors: lookup(config.Connectors), logger: cmp.Or(config.Logger, slog.Default()),
		operations: operations, build: config.Build.health(),
	}
	strict := apiserver.NewStrictHandlerWithOptions(h, nil, apiserver.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  h.requestError,
		ResponseErrorHandlerFunc: h.responseError,
	})
	router := http.NewServeMux()
	apiserver.HandlerWithOptions(strict, apiserver.StdHTTPServerOptions{
		BaseURL: apiBase, BaseRouter: router, ErrorHandlerFunc: h.requestError,
	})
	// Panic recovery goes inside authentication. The body limit and upload
	// deadlines need the server's original response writer.
	mux.Handle(apiBase+"/", h.authenticate(h.recoverPanics(h.authorise(router))))
	if config.Web != nil {
		mux.Handle("/", config.Web)
	}
	return cors(config.AllowedOrigins, contractMethods(operations), mux), nil
}

// recoverPanics answers a panic with a 500 and logs which request caused it. If
// a response has started, the connection is aborted instead.
// http.ErrAbortHandler is passed on, because it is used on purpose.
func (h *handlers) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kept := w.Header().Clone()
		tracked := &startTracker{ResponseWriter: w}
		defer func() {
			if value := recover(); value != nil {
				h.answerPanic(tracked, r, value, kept)
			}
		}()
		next.ServeHTTP(tracked, r)
	})
}

// kept holds the headers that were set before the handler ran. Only those are
// sent.
func (h *handlers) answerPanic(w *startTracker, r *http.Request, value any, kept http.Header) {
	if value == any(http.ErrAbortHandler) {
		panic(value)
	}
	h.logger.Error("request panicked", "method", r.Method, "path", r.URL.Path,
		"panic", value, "stack", string(debug.Stack()))
	if w.started {
		panic(http.ErrAbortHandler)
	}
	clear(w.Header())
	for name, values := range kept {
		w.Header()[name] = values
	}
	problem := apiserver.Problem{Title: "Internal error", Status: http.StatusInternalServerError}
	h.writeProblem(w, r, problem, "")
}

// startTracker records whether a response has started. A 1xx status does not
// count, except 101. API handlers only use WriteHeader and Write, so only those
// are tracked.
type startTracker struct {
	http.ResponseWriter
	started bool
}

func (t *startTracker) WriteHeader(status int) {
	if status >= http.StatusOK || status == http.StatusSwitchingProtocols {
		t.started = true
	}
	t.ResponseWriter.WriteHeader(status)
}

func (t *startTracker) Write(data []byte) (int, error) {
	t.started = true
	return t.ResponseWriter.Write(data)
}

// Allowed methods for CORS preflight requests, taken from the contract.
func contractMethods(operations map[string]operation) string {
	var methods []string
	for route := range operations {
		method, _, _ := strings.Cut(route, " ")
		if !slices.Contains(methods, method) {
			methods = append(methods, method)
		}
	}
	slices.Sort(methods)
	return strings.Join(methods, ", ")
}

func lookup(connectors []sdk.Metadata) func(id string) (sdk.Metadata, bool) {
	return func(id string) (sdk.Metadata, bool) {
		for _, meta := range connectors {
			if meta.ID == id {
				return meta, true
			}
		}
		return sdk.Metadata{}, false
	}
}

// cors lets browsers on allowed origins call the API. Authentication uses
// bearer tokens, never cookies.
func cors(allowed []string, methods string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		w.Header().Add("Vary", "Origin")
		permitted := origin != "" && slices.Contains(allowed, origin)
		if permitted {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			// Browsers hide this header otherwise. The web app uses it after a
			// 429.
			w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			if !permitted {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Methods", methods)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// The client may be gone, so write errors are ignored.
	_, _ = w.Write([]byte(body + "\n"))
}

// ParseOrigins splits a comma-separated list of origins.
func ParseOrigins(list string) []string {
	var origins []string
	for _, origin := range strings.Split(list, ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			origins = append(origins, strings.TrimSuffix(origin, "/"))
		}
	}
	return origins
}
