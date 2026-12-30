package access_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/store/db"
)

func source(t *testing.T, service *access.Service, name string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			id, err = q.CreateSource(context.Background(), db.CreateSourceParams{
				WorkspaceID: service.Workspace, Name: name, Integration: "fake",
				Config: []byte(`{"tenant":"` + name + `"}`),
			})
			return err
		})
	if err != nil {
		t.Fatalf("create source %s: %v", name, err)
	}
	return id
}

func settings(name string, sources ...string) access.ScannerSettings {
	return access.ScannerSettings{Name: name, Environment: "production", Sources: sources}
}

// addScanner adds a scanner named dmz and returns its token, both raw and
// authenticated.
func addScanner(
	t *testing.T, service *access.Service, p access.Principal, sources ...string,
) (access.CreatedToken, access.Principal) {
	t.Helper()
	created, err := service.AddScanner(context.Background(), p, settings("dmz", sources...),
		time.Hour)
	if err != nil {
		t.Fatalf("add scanner dmz: %v", err)
	}
	scanner, err := authenticate(service, created.Value)
	if err != nil {
		t.Fatalf("authenticate scanner dmz: %v", err)
	}
	return created, scanner
}

func TestAScannerTokenIsLimitedToItsSources(t *testing.T) {
	service, alice := newService(t)
	prod := source(t, service, "entra-prod")
	test := source(t, service, "entra-test")
	source(t, service, "entra-other")
	created, scanner := addScanner(t, service, alice, "entra-prod", test.String(),
		prod.String())
	if created.Role != access.RoleOperator || created.Scope != access.ScopeScanner ||
		created.ScannerID == uuid.Nil {
		t.Errorf("created = %+v; want an operator scanner token", created)
	}
	want := []uuid.UUID{prod, test}
	slices.SortFunc(want, compareUUID)
	if scanner.Scope != access.ScopeScanner || scanner.ScannerID != created.ScannerID ||
		!slices.Equal(scanner.Sources, want) {
		t.Errorf("authenticated as %+v; want the scanner with prod and test", scanner)
	}
	if !scanner.MayUseSource(prod) || scanner.MayUseSource(uuid.New()) {
		t.Error("a scanner token may use a source off its list")
	}
	if !alice.MayUseSource(uuid.New()) {
		t.Error("a person is limited to some sources")
	}
}

func compareUUID(a, b uuid.UUID) int {
	return slices.Compare(a[:], b[:])
}

func TestAddingAScannerIsChecked(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	source(t, service, "entra-prod")
	viewer := grant(t, service, alice, "bob", access.RoleViewer)
	_, token := addScanner(t, service, alice, "entra-prod")
	for name, tt := range map[string]struct {
		caller   access.Principal
		settings access.ScannerSettings
		lifetime time.Duration
		want     error
	}{
		"an unknown source": {alice, settings("a", "nope"), time.Hour, access.ErrUnknownSource},
		"a viewer":          {viewer, settings("b", "entra-prod"), time.Hour, access.ErrForbidden},
		"a token":           {token, settings("c", "entra-prod"), time.Hour, access.ErrForbidden},
		"a long lifetime": {
			alice, settings("d", "entra-prod"), 91 * 24 * time.Hour, access.ErrBadTokenRequest,
		},
		"a taken name": {alice, settings("dmz", "entra-prod"), time.Hour, access.ErrScannerNameTaken},
	} {
		_, err := service.AddScanner(ctx, tt.caller, tt.settings, tt.lifetime)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: error = %v, want %v", name, err, tt.want)
		}
	}
}

// If the creator's role drops below Operator, the token stops and the scanner
// is retired.
func TestAScannerTokenFollowsItsCreatorsRole(t *testing.T) {
	service, alice := newService(t)
	source(t, service, "entra-prod")
	bob := grant(t, service, alice, "bob", access.RoleAdministrator)
	created, _ := addScanner(t, service, bob, "entra-prod")
	grant(t, service, alice, "bob", access.RoleOperator)
	if _, err := authenticate(service, created.Value); err != nil {
		t.Errorf("after lowering bob to operator: %v; want the token working", err)
	}
	grant(t, service, alice, "bob", access.RoleViewer)
	if _, err := authenticate(service, created.Value); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("after lowering bob to viewer: error = %v, want refused", err)
	}
	if !retired(t, service, created.ScannerID) {
		t.Error("the scanner of the revoked token is still active")
	}
}

// retired also fails the test if the scanner does not exist, so that a missing
// scanner does not look like "not retired".
func retired(t *testing.T, service *access.Service, id uuid.UUID) bool {
	t.Helper()
	var rows []db.Scanner
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			rows, err = q.ListScanners(context.Background(), uuidArg(id))
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("scanner %s: found %d rows, want 1", id, len(rows))
	}
	return rows[0].RetiredAt.Valid
}

func TestReplacingAScannerToken(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	source(t, service, "entra-prod")
	first, err := service.AddScanner(ctx, alice, settings("dmz", "entra-prod"), 72*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.ReplaceScannerToken(ctx, alice, first.ScannerID, 48*time.Hour, false)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	if second.ScannerID != first.ScannerID {
		t.Errorf("the new token is for scanner %s, want %s", second.ScannerID, first.ScannerID)
	}
	expiry := tokenExpiry(t, service, alice, first.ID)
	if time.Until(expiry) > 24*time.Hour+time.Minute {
		t.Errorf("the replaced token expires %v, want within a day", expiry)
	}
	for _, value := range []string{first.Value, second.Value} {
		if _, err := authenticate(service, value); err != nil {
			t.Errorf("a token stopped working during the overlap: %v", err)
		}
	}
	if err := service.RevokeAPIToken(ctx, alice, first.ID); err != nil {
		t.Fatal(err)
	}
	if retired(t, service, first.ScannerID) {
		t.Error("revoking one of two tokens retired the scanner")
	}
	if err := service.RevokeAPIToken(ctx, alice, second.ID); err != nil {
		t.Fatal(err)
	}
	if !retired(t, service, first.ScannerID) {
		t.Error("revoking the last token left the scanner active")
	}
	_, err = service.ReplaceScannerToken(ctx, alice, first.ScannerID, time.Hour, false)
	if !errors.Is(err, access.ErrNotFound) {
		t.Errorf("replacing a retired scanner's token: error = %v, want not found", err)
	}
}

// A leaked token cannot wait out the overlap. Any Operator can stop it, also one
// who did not create it, and the scanner stays.
func TestReplacingALeakedScannerTokenStopsTheEarlierOnes(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	prod := source(t, service, "entra-prod")
	bob := grant(t, service, alice, "bob", access.RoleOperator)
	first, scanner := addScanner(t, service, alice, "entra-prod")
	second, err := service.ReplaceScannerToken(ctx, alice, first.ScannerID, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RequestScans(ctx, alice, first.ScannerID, nil, false); err != nil {
		t.Fatal(err)
	}
	third, err := service.ReplaceScannerToken(ctx, bob, first.ScannerID, time.Hour, true)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	for name, value := range map[string]string{"first": first.Value, "second": second.Value} {
		if _, err := authenticate(service, value); !errors.Is(err, access.ErrUnauthenticated) {
			t.Errorf("%s token: error = %v, want refused", name, err)
		}
	}
	if _, err := authenticate(service, third.Value); err != nil {
		t.Errorf("the new token: %v", err)
	}
	if mayUpload(t, service, scanner.TokenID, prod) {
		t.Error("an upload running with an earlier token may still write")
	}
	if retired(t, service, first.ScannerID) {
		t.Error("the scanner was retired")
	}
	if got := requestOutcomes(t, service, first.ScannerID); !slices.Equal(got, []string{"pending"}) {
		t.Errorf("request outcomes = %q, want one still open", got)
	}
	assertStoppedBy(t, service, bob, first.ID, second.ID)
	if n := auditActions(t, service, "api_token.revoked_presented"); n != 2 {
		t.Errorf("use of the revoked tokens audited %d times, want 2", n)
	}
}

// A token that expired long ago was not stopped now, so the audit log does not
// say it was.
func TestStoppingEarlierTokensDoesNotReportExpiredOnes(t *testing.T) {
	service, alice := newService(t)
	source(t, service, "entra-prod")
	old, _ := addScanner(t, service, alice, "entra-prod")
	inWorkspaceSQL(t, service.Workspace,
		`UPDATE api_tokens SET expires_at = now() - interval '1 day' WHERE id = $1`, old.ID)
	_, err := service.ReplaceScannerToken(
		context.Background(), alice, old.ScannerID, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	if n := auditActions(t, service, "api_token.revoked"); n != 0 {
		t.Errorf("%d tokens reported as stopped, want 0", n)
	}
}

// assertStoppedBy checks that the audit log says who stopped each of the tokens
// at once.
func assertStoppedBy(t *testing.T, service *access.Service, p access.Principal, ids ...uuid.UUID) {
	t.Helper()
	stopped := map[string]string{}
	err := service.Store.InWorkspace(context.Background(), p.Workspace,
		func(q *db.Queries) error {
			events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
			for _, e := range events {
				if e.Action == "api_token.revoked" &&
					strings.Contains(string(e.Detail), "stopped at once") {
					stopped[e.Target] = e.Actor
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, id := range ids {
		want[id.String()] = p.Actor()
	}
	if !maps.Equal(stopped, want) {
		t.Errorf("tokens stopped at once = %v, want %v", stopped, want)
	}
}

func mayUpload(t *testing.T, service *access.Service, token, source uuid.UUID) bool {
	t.Helper()
	var allowed bool
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			var err error
			allowed, err = q.ScannerTokenMayUpload(context.Background(),
				db.ScannerTokenMayUploadParams{TokenID: token, SourceID: source})
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return allowed
}

func tokenExpiry(
	t *testing.T, service *access.Service, p access.Principal, id uuid.UUID,
) time.Time {
	t.Helper()
	rows, err := service.ListAPITokens(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == id {
			return row.ExpiresAt
		}
	}
	t.Fatalf("token %s not listed", id)
	return time.Time{}
}

func TestRetiringAScanner(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	source(t, service, "entra-prod")
	created, _ := addScanner(t, service, alice, "entra-prod")
	if err := service.RequestScans(ctx, alice, created.ScannerID, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := service.RetireScanner(ctx, alice, created.ScannerID); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if _, err := authenticate(service, created.Value); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("a retired scanner's token: error = %v, want refused", err)
	}
	got := requestOutcomes(t, service, created.ScannerID)
	if !slices.Equal(got, []string{"cancelled"}) {
		t.Errorf("request outcomes = %v, want cancelled", got)
	}
	err := service.RetireScanner(ctx, alice, created.ScannerID)
	if !errors.Is(err, access.ErrNotFound) {
		t.Errorf("retiring twice: error = %v, want not found", err)
	}
	addScanner(t, service, alice, "entra-prod")
}

func requestOutcomes(t *testing.T, service *access.Service, id uuid.UUID) []string {
	t.Helper()
	var outcomes []string
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ListScanRequests(context.Background(), db.ListScanRequestsParams{
				ScannerIds: []uuid.UUID{id}, Since: time.Now().Add(-time.Hour),
			})
			for _, row := range rows {
				outcome := "pending"
				if row.Outcome.Valid {
					outcome = row.Outcome.String
				}
				outcomes = append(outcomes, outcome)
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(outcomes)
	return outcomes
}

func TestChangingAScannersSources(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	prod := source(t, service, "entra-prod")
	test := source(t, service, "entra-test")
	created, _ := addScanner(t, service, alice, "entra-prod", "entra-test")
	if err := service.RequestScans(ctx, alice, created.ScannerID, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := service.UpdateScanner(ctx, alice, created.ScannerID,
		settings("dmz-renamed", "entra-test")); err != nil {
		t.Fatalf("update: %v", err)
	}
	scanner, err := authenticate(service, created.Value)
	if err != nil || scanner.MayUseSource(prod) || !scanner.MayUseSource(test) {
		t.Errorf("after the change: %+v, %v; want test only", scanner, err)
	}
	if got := requestOutcomes(t, service, created.ScannerID); !slices.Equal(got,
		[]string{"cancelled", "pending"}) {
		t.Errorf("request outcomes = %v, want prod's cancelled and test's pending", got)
	}
	err = service.UpdateScanner(ctx, alice, uuid.New(), settings("x", "entra-test"))
	if !errors.Is(err, access.ErrNotFound) {
		t.Errorf("changing an unknown scanner: error = %v, want not found", err)
	}
}

// Sources are matched by name and integration.
func TestAPingSortsTheFilesSources(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	source(t, service, "entra-prod")
	source(t, service, "entra-test")
	source(t, service, "vault")
	_, scanner := addScanner(t, service, alice, "entra-prod", "entra-test", "vault")
	report := access.ScannerReport{Version: "0.4.0", Host: "scan01", Sources: []access.ReportedSource{
		{Name: "entra-prod", Integration: "fake"},
		{Name: "vault", Integration: "vault"},
		{Name: "unknown", Integration: "fake"},
	}}
	result, err := service.Ping(ctx, scanner, report)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if !slices.Equal(result.Configured, []string{"entra-prod"}) ||
		!slices.Equal(result.NotDetected, []string{"entra-test", "vault"}) ||
		len(result.NotAllowed) != 2 || result.Scanner != "dmz" {
		t.Errorf("result = %+v; want entra-prod configured, vault (wrong integration) and "+
			"unknown not allowed", result)
	}
	report.Sources = []access.ReportedSource{{Name: "entra-test", Integration: "fake"}}
	result, err = service.Ping(ctx, scanner, report)
	if err != nil || !slices.Equal(result.NotDetected, []string{"entra-prod", "vault"}) {
		t.Errorf("second ping = %+v, %v; want entra-prod unlinked", result, err)
	}
	if _, err := service.Ping(ctx, alice, report); !errors.Is(err, access.ErrNotAScanner) {
		t.Errorf("a person pinging: error = %v, want refused", err)
	}
}

// An upload marks only its own source on the uploading scanner's list, also when
// the scan stopped. A person's upload marks none.
func TestAnUploadMarksOnlyItsSource(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	prod := source(t, service, "entra-prod")
	test := source(t, service, "entra-test")
	other := source(t, service, "vault")
	created, scanner := addScanner(t, service, alice, "entra-prod", "entra-test")
	upload := func(p access.Principal, upload access.Uploaded) {
		t.Helper()
		if _, err := service.RecordUpload(ctx, p, upload, access.ScannerReport{}); err != nil {
			t.Fatal(err)
		}
	}
	upload(alice, access.Uploaded{Source: test, Run: uuid.New()})
	upload(scanner, access.Uploaded{Source: other, Run: uuid.New()})
	upload(scanner, access.Uploaded{Source: prod, Run: uuid.New(), Stopped: true})
	want := []uuid.UUID{prod}
	if got := reportedSources(t, service, created.ScannerID); !slices.Equal(got, want) {
		t.Errorf("reported sources = %v, want only prod %v", got, want)
	}
}

func reportedSources(t *testing.T, service *access.Service, id uuid.UUID) []uuid.UUID {
	t.Helper()
	var reported []uuid.UUID
	err := service.Store.InWorkspace(context.Background(), service.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ScannerSources(context.Background(), []uuid.UUID{id})
			for _, row := range rows {
				if row.ReportedAt.Valid {
					reported = append(reported, row.SourceID)
				}
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return reported
}

// Only pings from ilune run count as a try. Uploads and ilune ping do not, so a
// run that uploads many sources does not fail its own requests. A request fails
// at the run ping after its third try.
func TestScanRequestsAreTriedThreeTimes(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	prod := source(t, service, "entra-prod")
	test := source(t, service, "entra-test")
	source(t, service, "elsewhere")
	created, scanner := addScanner(t, service, alice, "entra-prod", "entra-test")
	err := service.RequestScans(ctx, alice, created.ScannerID, []string{"elsewhere"}, false)
	if !errors.Is(err, access.ErrNotOnScannerList) {
		t.Errorf("requesting a source off the list: error = %v", err)
	}
	if err := service.RequestScans(ctx, alice, created.ScannerID, nil, false); err != nil {
		t.Fatal(err)
	}
	err = service.RequestScans(ctx, alice, created.ScannerID, []string{"entra-test"}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []access.PendingScan{{Source: "entra-test", OverrideDeletionThreshold: true}}
	for range 5 {
		pending, err := service.RecordUpload(ctx, scanner,
			access.Uploaded{Source: prod, Run: uuid.New()}, access.ScannerReport{})
		if err != nil || !slices.Equal(pending, want) {
			t.Errorf("after prod's upload: pending = %+v, %v; want %+v", pending, err, want)
		}
	}
	for range 5 {
		result, err := service.Ping(ctx, scanner, access.ScannerReport{})
		if err != nil || !slices.Equal(result.ScanRequests, want) {
			t.Errorf("checking ping = %+v, %v; want entra-test pending, no try counted",
				result.ScanRequests, err)
		}
	}
	running := access.ScannerReport{Run: true}
	for range 3 {
		result, err := service.Ping(ctx, scanner, running)
		if err != nil || !slices.Equal(result.ScanRequests, want) {
			t.Errorf("ping = %+v, %v; want entra-test still pending", result.ScanRequests, err)
		}
	}
	result, err := service.Ping(ctx, scanner, running)
	if err != nil || len(result.ScanRequests) != 0 {
		t.Errorf("fourth ping = %+v, %v; want the request failed", result.ScanRequests, err)
	}
	if got := requestOutcomes(t, service, created.ScannerID); !slices.Equal(got,
		[]string{"failed", "uploaded"}) {
		t.Errorf("request outcomes = %v, want test failed and prod uploaded", got)
	}
	if err := service.RequestScans(ctx, alice, created.ScannerID, nil, false); err != nil {
		t.Fatal(err)
	}
	pending, err := service.RecordUpload(ctx, scanner,
		access.Uploaded{Source: test, Run: uuid.New()}, access.ScannerReport{})
	if err != nil || !slices.Equal(pending, []access.PendingScan{{Source: "entra-prod"}}) {
		t.Errorf("after test's upload: pending = %+v, %v; want prod only", pending, err)
	}
}

func TestRevokingTheLastTokenRetiresTheScanner(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	source(t, service, "entra-prod")
	created, _ := addScanner(t, service, alice, "entra-prod")
	if err := service.RequestScans(ctx, alice, created.ScannerID, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := service.RevokeAPIToken(ctx, alice, created.ID); err != nil {
		t.Fatal(err)
	}
	if !retired(t, service, created.ScannerID) {
		t.Error("revoking the only token left the scanner active")
	}
	got := requestOutcomes(t, service, created.ScannerID)
	if !slices.Equal(got, []string{"cancelled"}) {
		t.Errorf("request outcomes = %v, want cancelled", got)
	}
	if !audited(t, service, alice, "scanner.retired", created.ScannerID.String()) {
		t.Error("the retirement is not in the audit log")
	}
}

func audited(
	t *testing.T, service *access.Service, p access.Principal, action, target string,
) bool {
	t.Helper()
	found := false
	err := service.Store.InWorkspace(context.Background(), p.Workspace,
		func(q *db.Queries) error {
			rows, err := q.ListAudit(context.Background(), db.ListAuditParams{
				BeforeID: 0, PageSize: 100,
			})
			for _, row := range rows {
				found = found || (row.Action == action && row.Target == target)
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func uuidArg(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}

// Otherwise a token created during a demotion would survive it.
func TestATokenNeedsItsCreatorsCurrentRole(t *testing.T) {
	service, alice := newService(t)
	ctx := context.Background()
	source(t, service, "entra-prod")
	bob := grant(t, service, alice, "bob", access.RoleOperator)
	grant(t, service, alice, "bob", access.RoleViewer)
	_, err := service.AddScanner(ctx, bob, settings("dmz", "entra-prod"), time.Hour)
	if !errors.Is(err, access.ErrForbidden) {
		t.Errorf("adding a scanner as a demoted operator: error = %v, want forbidden", err)
	}
	_, err = service.CreateAPIToken(ctx, bob, access.TokenRequest{Name: "x", Lifetime: time.Hour})
	if !errors.Is(err, access.ErrForbidden) {
		t.Errorf("creating a token as a demoted operator: error = %v, want forbidden", err)
	}
	created, _ := addScanner(t, service, alice, "entra-prod")
	_, err = service.ReplaceScannerToken(ctx, bob, created.ScannerID, time.Hour, false)
	if !errors.Is(err, access.ErrForbidden) {
		t.Errorf("replacing a token as a demoted operator: error = %v, want forbidden", err)
	}
}
