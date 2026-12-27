package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/record"
)

// refuseOIDC is a verifier for a control plane that only accepts API tokens.
type refuseOIDC struct{}

func (refuseOIDC) Verify(context.Context, string) (access.Identity, error) {
	return access.Identity{}, errors.New("no OIDC provider in this test")
}

// testControlPlane is the real API on the test database, in its own workspace, with an
// administrator who can create tokens.
type testControlPlane struct {
	address string
	token   string
	service *access.Service
	admin   access.Principal
	// logs is what the control plane logged.
	logs *bytes.Buffer
}

// controlPlane runs the real API against the test database, in its own workspace, and returns its
// address and an administrator's API token.
func controlPlane(t *testing.T) (string, string) {
	t.Helper()
	plane := startControlPlane(t)
	return plane.address, plane.token
}

func startControlPlane(t *testing.T) testControlPlane {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run against the real API")
	}
	ctx := t.Context()
	database, err := store.Open(ctx, url)
	if err != nil {
		t.Fatalf("open the test database: %v", err)
	}
	t.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	workspace, err := database.EnsureWorkspace(ctx, "upload-test-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	service := &access.Service{Store: database, Verifier: refuseOIDC{}, Workspace: workspace}
	admin := access.Principal{
		Workspace: workspace, Kind: access.KindUser, Name: "admin",
		Issuer: "https://issuer.test", Subject: "admin",
	}
	bootstrap, err := service.IssueBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ClaimBootstrap(ctx, admin, bootstrap); err != nil {
		t.Fatalf("claim the administrator role: %v", err)
	}
	admin.Role = access.RoleAdministrator
	token, err := service.CreateAPIToken(ctx, admin,
		access.TokenRequest{Name: "pipeline", Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	handler, err := server.New(server.Config{
		Database: database, Access: service, Connectors: connectors.List(), Logger: logger,
		Ingest: &ingest.Service{Store: database, Metadata: connectors.Find, Logger: logger},
	})
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(handler)
	t.Cleanup(api.Close)
	return testControlPlane{
		address: api.URL, token: token.Value, service: service, admin: admin, logs: logs,
	}
}

// createSource creates a source for the fake connector's tenant 1111 through the API.
func createSource(t *testing.T, address, token, name string) {
	t.Helper()
	createTenantSource(t, address, token, name, "1111")
}

// createTenantSource creates a source for one tenant of the fake connector
// through the API.
func createTenantSource(t *testing.T, address, token, name, tenant string) {
	t.Helper()
	body := `{"name": "` + name + `", "integration": "fake", "config": {"tenant_id": "` +
		tenant + `"}}`
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		address+"/api/v1/sources", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close() //nolint:errcheck // Test response.
	if response.StatusCode != http.StatusCreated {
		answer, _ := io.ReadAll(response.Body)
		t.Fatalf("create source: %d %s", response.StatusCode, answer)
	}
}

// scanFile writes a complete scan of the fake connector and returns its path.
func scanFile(t *testing.T) string {
	t.Helper()
	config := useFake(t, assertAll(map[record.Unit]record.Status{
		"apps/tenant": record.StatusComplete, "activity/tenant": record.StatusComplete,
	}))
	dir := t.TempDir()
	path := filepath.Join(dir, "test.ndjson")
	code, _, stderr := runCommand(t, t.Context(), "scan", "--source", "test",
		"--config", config, "--output-dir", dir)
	if code != cli.ExitOK {
		t.Fatalf("scan exited %d: %s", code, stderr)
	}
	return path
}

// fakeSourceID is the source fakeSources lists.
const fakeSourceID = "6f0d6a52-6b7a-4c1e-9d0b-3b1b2f6a0c11"

// fakeHeader is a scan file's header line for the fake connector's tenant 1111.
const fakeHeader = `{"type":"header","schema":"0","connector":{"id":"fake","version":"1"},` +
	`"source":{"tenant_id":"1111"}}` + "\n"

// headerFile writes a scan file with only a header, for the fake connector's tenant 1111. That
// matches the source fakeSources lists. It also registers the fake integration, which upload needs
// to compare settings.
func headerFile(t *testing.T) string {
	t.Helper()
	useFake(t, nil)
	path := filepath.Join(t.TempDir(), "scan.ndjson")
	if err := os.WriteFile(path, []byte(fakeHeader), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeSources answers the source list with one source of the fake connector,
// tenant-one for tenant 1111, and reports whether r asked for it.
func fakeSources(w http.ResponseWriter, r *http.Request) bool {
	return listSources(w, r, fakeSource(fakeSourceID, "tenant-one", "1111"))
}

// listSources answers the source list with sources, and reports whether r
// asked for it.
func listSources(w http.ResponseWriter, r *http.Request, sources ...string) bool {
	if r.Method != http.MethodGet || r.URL.Path != "/api/v1/sources" {
		return false
	}
	_, _ = io.WriteString(w, "["+strings.Join(sources, ",")+"]")
	return true
}

// fakeSource is a source of the fake connector as the API lists it.
func fakeSource(id, name, tenant string) string {
	return `{"id":"` + id + `","name":"` + name + `","integration":"fake",` +
		`"config":{"tenant_id":"` + tenant + `"}}`
}

// A scan made elsewhere reaches the inventory through the API, in the source that matches its
// header. The same file sent again is refused as older than the latest run.
func TestUploadSendsAScanThroughTheAPI(t *testing.T) {
	path := scanFile(t) // registers the fake connector, which the control plane then lists
	address, token := controlPlane(t)
	createSource(t, address, token, "pipeline-tenant")
	t.Setenv(tokenVariable, token)
	t.Setenv(tokenVariable+cli.FileSuffix, "")

	code, stdout, stderr := runCommand(t, t.Context(), "upload", "--server", address,
		path)
	if code != cli.ExitOK {
		t.Fatalf("upload exited %d: %s", code, stderr)
	}
	for _, want := range []string{": complete", "apps/tenant", "applied", "Changes:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}

	code, _, stderr = runCommand(t, t.Context(), "upload", "--server", address,
		path)
	if code != cli.ExitFailed || !strings.Contains(stderr, "the control plane answered 400") {
		t.Errorf("a second upload of the same file = %d, %q; want refused", code, stderr)
	}
}

// A scan in a CI job reports its host and job, and the upload is recorded as coming from this CLI.
// The control plane keeps the two apart.
func TestUploadedScanCarriesItsOrigin(t *testing.T) {
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_REPOSITORY", "acme/infra")
	t.Setenv("GITHUB_RUN_ID", "77")
	path := scanFile(t)
	address, token := controlPlane(t)
	createSource(t, address, token, "pipeline-tenant")
	t.Setenv(tokenVariable, token)
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	if code, _, stderr := runCommand(t, t.Context(), "upload", "--server", address,
		path); code != cli.ExitOK {
		t.Fatalf("upload exited %d: %s", code, stderr)
	}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		address+"/api/v1/runs", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close() //nolint:errcheck // Test response.
	var page struct {
		Runs []struct {
			ActorName string `json:"actor_name"`
			Origin    struct {
				Seen     struct{ Address, Client string }
				Reported struct {
					Host     string
					CIJobURL string `json:"ci_job_url"`
				}
			}
		}
	}
	if err := json.NewDecoder(response.Body).Decode(&page); err != nil || len(page.Runs) != 1 {
		t.Fatalf("runs = %+v, %v; want one", page, err)
	}
	run := page.Runs[0]
	hostname, _ := os.Hostname()
	if run.Origin.Reported.Host != hostname ||
		run.Origin.Reported.CIJobURL != "https://github.com/acme/infra/actions/runs/77" {
		t.Errorf("reported origin = %+v, want host %q and the GitHub run", run.Origin.Reported,
			hostname)
	}
	if run.Origin.Seen.Address != "127.0.0.1" || run.Origin.Seen.Client != userAgent() {
		t.Errorf("seen origin = %+v, want 127.0.0.1 and %q", run.Origin.Seen, userAgent())
	}
	if run.ActorName != "pipeline" {
		t.Errorf("actor_name = %q, want the token's name", run.ActorName)
	}
}

func TestUploadRefusesAWrongTokenAsConfiguration(t *testing.T) {
	address, _ := controlPlane(t)
	path := scanFile(t)
	t.Setenv(tokenVariable, "ilune_not-a-token")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	code, _, stderr := runCommand(t, t.Context(), "upload", "--server", address,
		path)
	if code != cli.ExitUsage || !strings.Contains(stderr, "401") ||
		!strings.Contains(stderr, tokenVariable) {
		t.Errorf("upload with a wrong token = %d, %q; want exit 3 naming %s",
			code, stderr, tokenVariable)
	}
}

func TestUploadChecksItsSettings(t *testing.T) {
	t.Setenv(serverVariable, "")
	tests := []struct {
		name, server, token, want string
	}{
		{"no server", "", "t", "or give --server (or set ILUNE_SERVER)"},
		{"no token", "https://ilune.example.com", "", "no API token"},
		{"plain http elsewhere", "http://ilune.example.com", "t", "must be https"},
		{"not an address", "ilune.example.com", "t", "is not a URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(tokenVariable, tt.token)
			t.Setenv(tokenVariable+cli.FileSuffix, "")
			args := []string{"upload"}
			if tt.server != "" {
				args = append(args, "--server", tt.server)
			}
			args = append(args, "scan.ndjson")
			code, _, stderr := runCommand(t, t.Context(), args...)
			if code != cli.ExitUsage || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit %d, %q; want 3 and %q", code, stderr, tt.want)
			}
		})
	}
}

func TestUploadAllowsPlainHTTPOnlyToThisMachine(t *testing.T) {
	for _, address := range []string{
		"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080",
	} {
		if _, err := newUploader(address, "t", false); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// A file that no listed source matches is an error to fix, not to retry. The source is missing, or
// belongs to another integration or tenant.
func TestUploadNamesAMissingSource(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" || r.URL.Path != "/api/v1/sources" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		_, _ = io.WriteString(w, `[{"id":"`+uuid.NewString()+`","name":"other",`+
			`"integration":"fake","config":{"tenant_id":"2222"}},{"id":"`+uuid.NewString()+
			`","name":"elsewhere","integration":"entra","config":{"tenant_id":"1111"}}]`)
	}))
	t.Cleanup(api.Close)
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	code, _, stderr := runCommand(t, t.Context(), "upload", "--server", api.URL, headerFile(t))
	if code != cli.ExitUsage || !strings.Contains(stderr, `integration "fake"`) ||
		!strings.Contains(stderr, "tenant_id=1111") {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

// A redirect of any kind, even to the same host over http, is refused as a configuration problem,
// so the token never follows it. The error shows where it pointed, without the credentials or query
// that a Location can contain. A redirect with a body that never ends is refused too.
func TestUploadFollowsNoRedirect(t *testing.T) {
	var reached atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(target.Close)
	address, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	statuses := []int{
		http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	}
	for _, status := range statuses {
		location := func(r *http.Request) string {
			return "http://user:secret@" + address.Host + r.URL.Path + "?sig=abc"
		}
		want := fmt.Sprintf("answered %d %s, redirecting to %s/api/v1/sources", status,
			http.StatusText(status), target.URL)
		checkRedirectRefused(t, status, location, want)
	}
	checkRedirectRefused(t, http.StatusFound, func(r *http.Request) string {
		return "/elsewhere" + r.URL.Path
	}, "redirecting to http://127.0.0.1:")
	checkRedirectRefused(t, http.StatusFound, func(*http.Request) string { return "" },
		"answered 302 Found; give the address")
	if reached.Load() {
		t.Error("a redirect was followed")
	}
}

// checkRedirectRefused uploads to a server that redirects to location with
// status and sends a body it never finishes, and checks the refusal names want.
func checkRedirectRefused(
	t *testing.T, status int, location func(*http.Request) string, want string,
) {
	t.Helper()
	release := make(chan struct{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if to := location(r); to != "" {
			w.Header().Set("Location", to)
		}
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		<-release
	}))
	defer api.Close()
	defer close(release)
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	// The refusal needs no body. Reading this one, which never ends, would wait until the upload's
	// own limits.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	code, _, stderr := runCommand(t, ctx, "upload", "--server", api.URL, headerFile(t))
	if code != cli.ExitUsage || !strings.Contains(stderr, want) ||
		strings.Contains(stderr, "secret") || strings.Contains(stderr, "sig=") {
		t.Errorf("%d: exit %d, %q", status, code, stderr)
	}
}

func TestUploadShowsTheProblemDetail(t *testing.T) {
	err := refusal(http.StatusConflict,
		[]byte(`{"title": "Conflict", "status": 409, "detail": "a run is in progress"}`))
	if !strings.Contains(err.Error(), "409 Conflict: a run is in progress") {
		t.Errorf("refusal = %q", err)
	}
}

func TestRunExitCodes(t *testing.T) {
	for state, want := range map[string]int{
		"complete": cli.ExitOK, "complete_with_warnings": cli.ExitOK, "partial": cli.ExitPartial,
		"failed": cli.ExitFailed, "cancelled": cli.ExitCancelled,
	} {
		if got := runExitCode(state); got != want {
			t.Errorf("%s = %d, want %d", state, got, want)
		}
	}
}

func TestDescribeUploadListsUnseenInstances(t *testing.T) {
	var run uploadedRun
	if err := json.Unmarshal([]byte(`{"id": "r", "state": "complete", "coverage": [],
		"unseen": ["secrets/old-subscription"]}`), &run); err != nil {
		t.Fatal(err)
	}
	got := describeUpload(run)
	if !bytes.Contains([]byte(got), []byte("secrets/old-subscription")) {
		t.Errorf("description = %q", got)
	}
	if strings.Contains(got, "deletion threshold") {
		t.Errorf("description = %q, want no held instances", got)
	}
}

func TestDescribeUploadNamesTheCause(t *testing.T) {
	var run uploadedRun
	if err := json.Unmarshal([]byte(`{"id": "r", "state": "failed", "coverage": [
		{"unit": "kv_secrets/cluster", "status": "failed", "reason": "unreachable",
		 "cause": "dns", "reconciliation": "unit_not_complete"}]}`), &run); err != nil {
		t.Fatal(err)
	}
	if got := describeUpload(run); !strings.Contains(got, "[unreachable: dns]") {
		t.Errorf("description = %q, want the reason with its cause", got)
	}
}

// The unseen instances that the deletion threshold held are listed, with the flag that retires
// them.
func TestDescribeUploadListsHeldInstances(t *testing.T) {
	var run uploadedRun
	if err := json.Unmarshal([]byte(`{"id": "r", "state": "complete", "coverage": [],
		"unseen": ["secrets/sub-b"], "unseen_held": ["secrets/sub-b"]}`), &run); err != nil {
		t.Fatal(err)
	}
	got := describeUpload(run)
	if !strings.Contains(got, heldNotice+"  secrets/sub-b\n") {
		t.Errorf("description = %q, want sub-b under the held notice", got)
	}
}

// An unseen instance with records marked absent is listed as deleted, not under the notice that
// says its records were kept.
func TestDescribeUploadListsAbsentInstances(t *testing.T) {
	var run uploadedRun
	if err := json.Unmarshal([]byte(`{"id": "r", "state": "complete", "coverage": [],
		"unseen": ["secrets/sub-b", "secrets/vault-a"],
		"unseen_absent": ["secrets/vault-a"]}`), &run); err != nil {
		t.Fatal(err)
	}
	got := describeUpload(run)
	if !strings.Contains(got, unseenNotice+"  secrets/sub-b\n"+absentNotice+"  secrets/vault-a\n") {
		t.Errorf("description = %q, want sub-b kept and vault-a marked absent", got)
	}
}

// A scanner token sees the sources of its scanner, so a pipeline can upload with it.
func TestUploadWorksWithAScannerToken(t *testing.T) {
	path := scanFile(t)
	plane := startControlPlane(t)
	createSource(t, plane.address, plane.token, "pipeline-tenant")
	scanner, err := plane.service.AddScanner(t.Context(), plane.admin, access.ScannerSettings{
		Name: "ci", Environment: "production", Sources: []string{"pipeline-tenant"},
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(tokenVariable, scanner.Value)
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	code, stdout, stderr := runCommand(t, t.Context(), "upload", "--server", plane.address,
		path)
	if code != cli.ExitOK || !strings.Contains(stdout, ": complete") {
		t.Errorf("upload with a scanner token = %d, %q, %q", code, stdout, stderr)
	}
}

// --override-deletion-threshold reaches the server as override_deletion_threshold=true. The
// parameter is absent without the flag.
func TestUploadSendsTheDeletionThresholdOverride(t *testing.T) {
	for _, override := range []bool{true, false} {
		var got string
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fakeSources(w, r) {
				return
			}
			got = r.URL.Query().Get("override_deletion_threshold")
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
		}))
		t.Setenv(tokenVariable, "t")
		t.Setenv(tokenVariable+cli.FileSuffix, "")
		args := []string{"upload", "--server", api.URL}
		if override {
			args = append(args, "--override-deletion-threshold")
		}
		code, _, stderr := runCommand(t, t.Context(), append(args, headerFile(t))...)
		api.Close()
		want := map[bool]string{true: "true", false: ""}[override]
		if code != cli.ExitOK || got != want {
			t.Errorf("override %v: exit %d, query %q, stderr %q", override, code, got, stderr)
		}
	}
}

// net/http quotes a Location it cannot parse, even with redirects refused, and
// a proxy's broken redirect could carry a code in its query.
func TestUploadNeverQuotesABrokenLocation(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://sso.example/%zz?code=PROXY-CODE")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(api.Close)
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	path := filepath.Join(t.TempDir(), "scan.ndjson")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCommand(t, t.Context(), "upload", "--server", api.URL,
		path)
	if code != cli.ExitUsage || strings.Contains(stderr, "PROXY-CODE") ||
		!strings.Contains(stderr, "answered 302 Found with a Location that is not a URL; "+
			"give the address") {
		t.Errorf("exit %d, %q; want the status without the Location", code, stderr)
	}
}

// --server refuses any @, however url.Parse reads it, and never shows a password typed into the
// address.
func TestServerAddressRefusesAnAt(t *testing.T) {
	const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"
	for _, server := range []string{
		"https://alice:" + marker + "@ilune.example.com",
		"https://alice:1234?" + marker + "@ilune.example.com",
		"https://alice:1234/" + marker + "@ilune.example.com",
		"https://u:" + marker + "@h:bad",
	} {
		_, err := serverAddress(server, false)
		if err == nil || strings.Contains(err.Error(), marker) ||
			!strings.Contains(err.Error(), "must not hold an @") {
			t.Errorf("serverAddress error = %v, want the @ refused without the password", err)
		}
	}
	if _, err := serverAddress("http://127.0.0.1:8080/", false); err != nil {
		t.Errorf("serverAddress refused the local control plane: %v", err)
	}
}

// uploadServer lists the fake source under name, accepts every upload to it
// with the token t, and counts the uploads.
func uploadServer(t *testing.T, name string) (string, *atomic.Int32) {
	t.Helper()
	var uploads atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer t":
			w.WriteHeader(http.StatusUnauthorized)
		case listSources(w, r, fakeSource(fakeSourceID, name, "1111")):
		case r.URL.Path == "/api/v1/sources/"+fakeSourceID+"/uploads":
			uploads.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(api.Close)
	return api.URL, &uploads
}

// A folder sends every .ndjson file in it, each to the source that matches its header. A file that
// matches no source is refused and named in the summary, and the others are still sent.
// realTempDir returns a temporary folder without links in its path. On macOS, t.TempDir is reached
// through one, and upload prints the path that a folder leads to.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestUploadSendsAFolder(t *testing.T) {
	address, uploads := uploadServer(t, "tenant-one")
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	useFake(t, nil)
	dir := realTempDir(t)
	other := strings.Replace(fakeHeader, "1111", "2222", 1)
	for name, content := range map[string]string{
		"a.ndjson": fakeHeader, "b.ndjson": fakeHeader, "other.ndjson": other,
		"notes.txt": "not a scan",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := runCommand(t, t.Context(), "upload", "--server", address, dir)
	if code != cli.ExitUsage || uploads.Load() != 2 {
		t.Fatalf("exit %d after %d uploads; want 3 after 2\n%s%s", code, uploads.Load(),
			stdout, stderr)
	}
	if !strings.Contains(stdout, "a.ndjson to tenant-one") ||
		!strings.Contains(stderr, "3 files sent; exit 3 from "+filepath.Join(dir, "other.ndjson")) {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	empty := t.TempDir()
	code, _, stderr = runCommand(t, t.Context(), "upload", "--server", address, empty)
	if code != cli.ExitUsage || !strings.Contains(stderr, "holds no .ndjson file") {
		t.Errorf("empty folder: exit %d, %q", code, stderr)
	}
}

// Without --server, the server section of the scanner configuration gives the address and names the
// variable with the token. --server and --config cannot both be given.
func TestUploadUsesTheConfigurationsServer(t *testing.T) {
	address, uploads := uploadServer(t, "tenant-one")
	t.Setenv(serverVariable, "")
	t.Setenv("ILUNE_TEST_UPLOAD_TOKEN", "t")
	bare := useFake(t, nil) // registers the fake integration the file below uses
	config := filepath.Join(t.TempDir(), "ilune.yaml")
	content := "server:\n  url: " + address + "\n  token: ${ILUNE_TEST_UPLOAD_TOKEN}\n" +
		"sources:\n  test:\n    integration: fake\n    credential: {type: azure_cli}\n" +
		"    hosts: [source.example]\n    settings: {tenant_id: \"1111\"}\n"
	if err := os.WriteFile(config, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCommand(t, t.Context(), "upload", "-c", config, headerFile(t))
	if code != cli.ExitOK || uploads.Load() != 1 {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	code, _, stderr = runCommand(t, t.Context(), "upload", "-c", config, "--server", address,
		headerFile(t))
	if code != cli.ExitUsage || !strings.Contains(stderr, "none of the others can be") {
		t.Errorf("--config with --server: exit %d, %q", code, stderr)
	}
	code, _, stderr = runCommand(t, t.Context(), "upload", "-c", bare, headerFile(t))
	if code != cli.ExitUsage || !strings.Contains(stderr, "has no server section") {
		t.Errorf("no server section: exit %d, %q", code, stderr)
	}
}

// Ctrl-C during a folder's upload stops it. The rest is not sent, and the command exits as
// cancelled.
func TestUploadStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var uploads atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fakeSources(w, r) {
			return
		}
		uploads.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
	}))
	t.Cleanup(api.Close)
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	useFake(t, nil)
	dir := t.TempDir()
	for _, name := range []string{"a.ndjson", "b.ndjson", "c.ndjson"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(fakeHeader), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The stop comes once the first file's upload is reported, so it succeeded.
	var reported atomic.Bool
	stdout := &cancellingWriter{cancel: cancel, after: "a.ndjson to tenant-one", seen: &reported}
	var stderr strings.Builder
	code := run(ctx, []string{"upload", "--server", api.URL, dir}, stdout, &stderr)
	if code != cli.ExitCancelled || uploads.Load() != 1 || !reported.Load() ||
		!strings.Contains(stderr.String(), "the remaining files were not sent") ||
		strings.Contains(stderr.String(), "stopped before the upload started") {
		t.Errorf("exit %d after %d uploads, %q", code, uploads.Load(), stderr.String())
	}
}

// How folders and files are expanded:
//   - A folder's name is taken as it is, never as a pattern.
//   - A file reached by several paths, a link among them, is sent once.
//   - A folder with a name that ends in .ndjson is not a scan file.
//   - link/.. goes where the system takes it.
//
// A file is sent once when the current folder is reached through a link, as macOS's /tmp is.
func TestStreamFilesFromALinkedFolder(t *testing.T) {
	dir := realTempDir(t)
	file := filepath.Join(dir, "a.ndjson")
	if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	t.Chdir(link)
	got, err := streamFiles([]string{file, "a.ndjson"})
	if err != nil || len(got) != 1 || got[0] != file {
		t.Errorf("streamFiles = %v, %v; want only %s", got, err, file)
	}
}

func TestStreamFiles(t *testing.T) {
	root := realTempDir(t)
	dir := filepath.Join(root, "scans[prod]")
	if err := os.MkdirAll(filepath.Join(dir, "old.ndjson"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(dir, "a.ndjson")
	if err := os.WriteFile(a, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	link := filepath.Join(root, "latest")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	got, err := streamFiles([]string{
		dir, a, dir + "/", filepath.Join("scans[prod]", "a.ndjson"),
		link,
	})
	if err != nil || len(got) != 1 || got[0] != filepath.Join(dir, "a.ndjson") {
		t.Errorf("streamFiles = %v, %v; want only %s", got, err, a)
	}
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(root, "inner")
	if err := os.Symlink(nested, inner); err != nil {
		t.Fatal(err)
	}
	through := inner + string(filepath.Separator) + ".." // not Join, which cleans it away
	got, err = streamFiles([]string{through})
	if err != nil || len(got) != 1 || filepath.Base(got[0]) != "a.ndjson" {
		t.Errorf("streamFiles(%s) = %v, %v; want the folder the link leads to", through, got, err)
	}
}
