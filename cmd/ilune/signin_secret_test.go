package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Nothing of a credential, a token or a source's error text reaches a ping, the
// database, a log or the audit log. The results do.
func TestASignInResultCarriesNoSecret(t *testing.T) {
	const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"
	useFake(t, completeScan()) // the control plane lists the connectors it starts with
	plane := startControlPlane(t)
	createSource(t, plane.address, plane.token, "refused")
	createTenantSource(t, plane.address, plane.token, "no-token", "2222")
	scanner, err := plane.service.AddScanner(t.Context(), plane.admin, access.ScannerSettings{
		Name: "ci", Environment: "production", Sources: []string{"refused", "no-token"},
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	address, sent := recordingProxy(t, plane.address)
	refused := answers(401, 401) // its body holds the marker
	noToken := errors.New("the credential " + marker + "-credential was not accepted")
	config := probeSources(t, address, map[string]roundTripper{
		"refused": func(r *http.Request) (*http.Response, error) {
			r.Header.Set("Authorization", "Bearer "+marker+"-token")
			return refused(r)
		},
		"no-token": answers(&fetch.SignInError{Err: noToken}, &fetch.SignInError{Err: noToken}),
	})
	t.Setenv("ILUNE_TEST_PING_TOKEN", scanner.Value)

	_, stdout, stderr := runCommand(t, t.Context(), "ping", "-c", config)

	stored := databaseText(t, scanner.ScannerID, plane.service.Workspace)
	if got := strings.Count(stored, "sign_in_failed"); got < 2 {
		t.Errorf("%d results stored, want 2: %s%s", got, stdout, stderr)
	}
	audit := apiText(t, plane.address+"/api/v1/audit", plane.token)
	for where, text := range map[string]string{
		"a ping": sent(), "the database": stored, "the server's log": plane.logs.String(),
		"the audit log": audit, "the scanner's output": stdout + stderr,
	} {
		if strings.Contains(text, marker) {
			t.Errorf("%s holds a secret: %s", where, text)
		}
	}
}

// recordingProxy forwards to the control plane, and returns the bodies sent.
func recordingProxy(t *testing.T, address string) (string, func() string) {
	t.Helper()
	target, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var bodies bytes.Buffer
	forward := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies.Write(body)
		mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL, func() string {
		mu.Lock()
		defer mu.Unlock()
		return bodies.String()
	}
}

// databaseText returns every column of every row of the workspace, and checks that it holds the
// scanner.
func databaseText(t *testing.T, scanner, workspace uuid.UUID) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT format('%I', tablename) FROM pg_tables
		WHERE schemaname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, table := range tables {
		// Row-level security shows the rows of one workspace at a time.
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`,
			workspace.String()); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(ctx, "SELECT t::text FROM "+table+" AS t")
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(strings.Join(lines, "\n") + "\n")
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(out.String(), scanner.String()) {
		t.Fatal("the dump does not hold the scanner")
	}
	return out.String()
}

func apiText(t *testing.T, address, token string) string {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %v %s", address, response.StatusCode, err, body)
	}
	return string(body)
}
