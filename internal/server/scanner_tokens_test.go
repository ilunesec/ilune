package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// uploadAs uploads a stream to a source with the given bearer token.
func (f *inventoryFixture) uploadAs(token, source string, data []byte) response {
	f.t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+source+"/uploads", bytes.NewReader(data))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/x-ndjson")
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	res := response{status: recorder.Code, raw: recorder.Body.String()}
	_ = json.Unmarshal(recorder.Body.Bytes(), &res.body)
	return res
}

// newScanner adds a scanner named ci for the fixture's source and returns its
// ID and token.
func (f *inventoryFixture) newScanner() (string, string) {
	f.t.Helper()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{"name": "ci", "environment": "production", "sources": []string{"tenant-one"}})
	token, _ := created.body["token"].(map[string]any)
	scanner, _ := created.body["scanner"].(map[string]any)
	if token["scope"] != "scanner" || token["role"] != "operator" || scanner["id"] == nil {
		f.t.Fatalf("created scanner = %s; want a scanner with an operator scanner token",
			created.raw)
	}
	id, _ := scanner["id"].(string)
	value, _ := token["token"].(string)
	return id, value
}

// A scanner token uploads to its scanner's sources and nowhere else, and sees
// only those.
func TestAScannerTokenUploadsOnlyToItsSources(t *testing.T) {
	f := newInventoryFixture(t)
	other := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-two", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-2"},
		})
	otherID, _ := other.body["id"].(string)
	scannerID, token := f.newScanner()

	stream := f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1")
	if res := f.uploadAs(token, f.source, stream); res.status != http.StatusCreated {
		t.Errorf("upload to its source = %d, want 201: %s", res.status, res.raw)
	}
	elsewhere := f.stream([]record.Line{app(2, "payroll")}, record.StatusComplete, "tenant-2")
	if res := f.uploadAs(token, otherID, elsewhere); res.status != http.StatusForbidden {
		t.Errorf("upload to another source = %d, want 403: %s", res.status, res.raw)
	}
	me := f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil)
	if me.body["scope"] != "scanner" || me.body["scanner_id"] != scannerID ||
		!strings.Contains(me.raw, f.source) {
		t.Errorf("a scanner token's me = %s; want its scope, scanner and source", me.raw)
	}
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/sources", token, nil)
	if len(listed.list) != 1 || !strings.Contains(listed.raw, `"tenant-one"`) {
		t.Errorf("a scanner token lists %s; want only tenant-one", listed.raw)
	}
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	if !strings.Contains(audit.raw, `"target":"UploadScan","outcome":"denied"`) &&
		!strings.Contains(audit.raw, `"outcome":"denied","target":"UploadScan"`) {
		t.Errorf("the refused upload is not audited: %s", audit.raw)
	}
}

// Every operation but its own four refuses a scanner token, including any
// added to the contract later.
func TestAScannerTokenCanCallNothingElse(t *testing.T) {
	f := newInventoryFixture(t)
	_, token := f.newScanner()
	own := map[string]bool{"getMe": true, "listSources": true, "uploadScan": true, "ping": true}
	for _, operation := range contractOperations(t) {
		// Path IDs name the token's own source, so only the scope decides.
		path := strings.ReplaceAll(operation.path, "00000000-0000-0000-0000-000000000000",
			f.source)
		res := f.call(operation.method, path, token, nil)
		refused := res.status == http.StatusForbidden
		if own[operation.name] == refused {
			t.Errorf("%s with a scanner token = %d, want refused=%v", operation.name, res.status,
				!own[operation.name])
		}
	}
}

// The only scope that a token request may have is role.
func TestTokenScopeRequestsAreChecked(t *testing.T) {
	f := newInventoryFixture(t)
	for _, body := range []map[string]any{
		{"name": "x", "scope": "upload", "sources": []string{"tenant-one"}},
		{"name": "x", "scope": "scanner"},
		{"name": "x", "scope": "everything"},
	} {
		f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/tokens", aliceToken, body)
	}
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
		map[string]any{"name": "x", "scope": "role"})
}

// A ping reports the sources in the scanner's file. A requested scan is sent
// with each ping and upload reply until the scanner uploads the source.
func TestPingAndRequestedScans(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	ping := map[string]any{"version": "0.4.0", "host": "scan01", "sources": []map[string]string{
		{"name": "tenant-one", "integration": "fake"}, {"name": "tenant-nine", "integration": "fake"},
	}}
	reply := f.expect(http.StatusOK, http.MethodPost, "/api/v1/ping", token, ping)
	if reply.body["scanner"] != "ci" || !strings.Contains(reply.raw, `"configured":["tenant-one"]`) ||
		!strings.Contains(reply.raw, `"tenant-nine"`) {
		t.Errorf("ping reply = %s; want tenant-one configured and tenant-nine not allowed", reply.raw)
	}
	f.expect(http.StatusForbidden, http.MethodPost, "/api/v1/ping", aliceToken, ping)
	for _, host := range []string{"scan01\n\u202eevil", "scan 01", strings.Repeat("h", 256)} {
		f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/ping", token,
			map[string]any{"version": "0.4.0", "host": host, "sources": []any{}})
	}

	f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/scanners/"+scannerID+"/scans",
		aliceToken, map[string]any{"override_deletion_threshold": true})
	reply = f.expect(http.StatusOK, http.MethodPost, "/api/v1/ping", token, ping)
	if !strings.Contains(reply.raw,
		`"scan_requests":[{"override_deletion_threshold":true,"source":"tenant-one"}]`) {
		t.Errorf("ping reply = %s; want tenant-one's requested scan", reply.raw)
	}
	stream := f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1")
	uploaded := f.uploadAs(token, f.source, stream)
	if uploaded.status != http.StatusCreated || !strings.Contains(uploaded.raw, `"scan_requests":[]`) {
		t.Errorf("upload = %d %s; want 201 and no scans left waiting", uploaded.status, uploaded.raw)
	}
	scanner := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners/"+scannerID, aliceToken, nil)
	for _, want := range []string{
		`"reported_host":"scan01"`, `"state":"configured"`, `"state":"uploaded"`,
		`"not_allowed":[{"integration":"fake","name":"tenant-nine"}]`,
	} {
		if !strings.Contains(scanner.raw, want) {
			t.Errorf("scanner = %s; want it to contain %s", scanner.raw, want)
		}
	}
}

// A pipeline scanner never pings, so its uploads are what show that each source
// is in its file. A refused upload stores nothing, so it shows nothing.
func TestAnUploadShowsTheSourceIsInTheScannersFile(t *testing.T) {
	f := newInventoryFixture(t)
	second := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-two", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-2"},
		})
	secondID, _ := second.body["id"].(string)
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{
			"name": "ci", "environment": "production",
			"sources": []string{"tenant-one", "tenant-two"},
		})
	scanner, _ := created.body["scanner"].(map[string]any)
	scannerID, _ := scanner["id"].(string)
	issued, _ := created.body["token"].(map[string]any)
	token, _ := issued["token"].(string)
	states := func() map[string]string {
		got := f.get("/api/v1/scanners/" + scannerID).body
		sources, _ := got["sources"].([]any)
		states := map[string]string{}
		for _, entry := range sources {
			source, _ := entry.(map[string]any)
			name, _ := source["name"].(string)
			state, _ := source["state"].(string)
			if _, reported := source["reported_at"]; reported != (state == "configured") {
				t.Errorf("source %v: reported_at and state disagree", source)
			}
			states[name] = state
		}
		return states
	}
	upload := func(source, tenant string, status int) {
		stream := f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, tenant)
		if res := f.uploadAs(token, source, stream); res.status != status {
			t.Errorf("upload = %d, want %d: %s", res.status, status, res.raw)
		}
	}

	upload(secondID, "tenant-1", http.StatusBadRequest)
	upload(f.source, "tenant-1", http.StatusCreated)
	want := map[string]string{"tenant-one": "configured", "tenant-two": "not_detected"}
	if got := states(); !maps.Equal(got, want) {
		t.Errorf("after one upload and one refused: states = %v, want %v", got, want)
	}
	upload(secondID, "tenant-2", http.StatusCreated)
	want["tenant-two"] = "configured"
	if got := states(); !maps.Equal(got, want) {
		t.Errorf("after both uploads: states = %v, want %v", got, want)
	}
	f.expect(http.StatusOK, http.MethodPost, "/api/v1/ping", token, map[string]any{
		"version": "0.4.0", "host": "scan01",
		"sources": []map[string]string{{"name": "tenant-two", "integration": "fake"}},
	})
	want["tenant-one"] = "not_detected"
	if got := states(); !maps.Equal(got, want) {
		t.Errorf("after a ping without tenant-one: states = %v, want %v", got, want)
	}
}

// Each scanner has its own token, and there is no built-in scanner. A retired
// one stays listed.
func TestListingReplacingAndRetiringScanners(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners", aliceToken, nil)
	first, _ := listed.list[0].(map[string]any)
	if len(listed.list) != 1 || first["id"] != scannerID || first["name"] != "ci" {
		t.Errorf("scanners = %s; want only ci", listed.raw)
	}
	f.expect(http.StatusBadRequest, http.MethodPut, "/api/v1/scanners/"+scannerID, aliceToken,
		map[string]any{"name": "ci", "environment": "production"})
	f.expect(http.StatusOK, http.MethodPut, "/api/v1/scanners/"+scannerID, aliceToken,
		map[string]any{"name": "ci", "environment": "production", "sources": []string{"tenant-one"}})
	replaced := f.expect(http.StatusCreated, http.MethodPost,
		"/api/v1/scanners/"+scannerID+"/token", aliceToken, map[string]any{"expires_in_days": 30})
	if replaced.body["scanner_id"] != scannerID || replaced.body["token"] == token {
		t.Errorf("replaced token = %s; want a new token for the scanner", replaced.raw)
	}
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/scanners/"+scannerID, aliceToken, nil)
	f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/me", token, nil)
	retired := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners/"+scannerID, aliceToken, nil)
	if retired.body["retired_at"] == nil {
		t.Errorf("retired scanner = %s; want retired_at", retired.raw)
	}
	f.expect(http.StatusNotFound, http.MethodDelete, "/api/v1/scanners/"+scannerID, aliceToken, nil)
}

// The request can ask to stop the earlier tokens at once, for a leaked one.
func TestReplacingAScannerTokenCanStopTheEarlierOne(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	path := "/api/v1/scanners/" + scannerID + "/token"
	kept := f.expect(http.StatusCreated, http.MethodPost, path, aliceToken,
		map[string]any{"revoke_earlier_tokens": false})
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", token, nil)
	second, _ := kept.body["token"].(string)
	stopped := f.expect(http.StatusCreated, http.MethodPost, path, aliceToken,
		map[string]any{"revoke_earlier_tokens": true})
	f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/me", token, nil)
	f.expect(http.StatusUnauthorized, http.MethodGet, "/api/v1/me", second, nil)
	third, _ := stopped.body["token"].(string)
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/me", third, nil)
}

func TestScannerSettingsAreChecked(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = "tenant-one"
	}
	for name, tt := range map[string]struct {
		body map[string]any
		want int
	}{
		"no name": {map[string]any{"environment": "production", "sources": []string{}}, 400},
		"an unknown environment": {
			map[string]any{"name": "a", "environment": "prod", "sources": []string{}}, 400,
		},
		"a zero interval": {map[string]any{
			"name": "a", "environment": "testing", "expected_interval_hours": 0,
			"sources": []string{},
		}, 400},
		"too many sources": {
			map[string]any{"name": "a", "environment": "testing", "sources": tooMany}, 400,
		},
		"an unknown source": {
			map[string]any{"name": "a", "environment": "testing", "sources": []string{"nope"}}, 400,
		},
		"a taken name": {
			map[string]any{"name": "ci", "environment": "testing", "sources": []string{}}, 409,
		},
	} {
		res := f.call(http.MethodPost, "/api/v1/scanners", aliceToken, tt.body)
		if res.status != tt.want {
			t.Errorf("%s: POST /scanners = %d, want %d: %s", name, res.status, tt.want, res.raw)
		}
	}
}

// Only a ping from ilune run counts as an attempt. A ping from ilune ping can be
// sent any number of times.
func TestOnlyARunPingCountsATry(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/scanners/"+scannerID+"/scans",
		aliceToken, nil)
	ping := func(run bool) string {
		return f.expect(http.StatusOK, http.MethodPost, "/api/v1/ping", token, map[string]any{
			"version": "0.4.0", "host": "scan01", "sources": []any{}, "run": run,
		}).raw
	}
	for range 5 {
		if reply := ping(false); !strings.Contains(reply, `"source":"tenant-one"`) {
			t.Fatalf("checking ping = %s, want the scan still requested", reply)
		}
	}
	for range 3 {
		ping(true)
	}
	if reply := ping(true); strings.Contains(reply, `"source":"tenant-one"`) {
		t.Errorf("fourth run ping = %s, want the request failed after three tries", reply)
	}
}

// retireDuringUpload retires a scanner while its upload is being read. This
// happens either before the run opens, or after it opens and before the scan is
// applied.
type retireDuringUpload struct {
	f       *inventoryFixture
	scanner string
	body    *bytes.Reader
	atEnd   bool
	retired bool
}

func (r *retireDuringUpload) Read(p []byte) (int, error) {
	if !r.retired && !r.atEnd {
		r.retire()
	}
	n, err := r.body.Read(p)
	if !r.retired && errors.Is(err, io.EOF) {
		r.retire()
	}
	return n, err
}

func (r *retireDuringUpload) retire() {
	r.retired = true
	r.f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/scanners/"+r.scanner,
		aliceToken, nil)
}

// A scanner retired while its upload is under way, after its token was
// accepted, has the upload refused and audited as refused, before its run
// opens or after.
func TestAScannerRetiredDuringItsUploadIsRefused(t *testing.T) {
	for name, atEnd := range map[string]bool{"before the run": false, "after the run": true} {
		t.Run(name, func(t *testing.T) {
			f := newInventoryFixture(t)
			scanner, token := f.newScanner()
			body := &retireDuringUpload{f: f, scanner: scanner, atEnd: atEnd, body: bytes.NewReader(
				f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1"))}
			request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
				"/api/v1/sources/"+f.source+"/uploads", body)
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", "application/x-ndjson")
			recorder := newUploadRecorder()
			f.handler.ServeHTTP(recorder, request)
			if !body.retired {
				t.Fatal("the scanner was never retired during the upload")
			}
			if recorder.Code != http.StatusForbidden {
				t.Errorf("upload by a scanner retired during it = %d, want 403: %s",
					recorder.Code, recorder.Body.String())
			}
			audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
			if !strings.Contains(audit.raw, `"target":"UploadScan","outcome":"denied"`) &&
				!strings.Contains(audit.raw, `"outcome":"denied","target":"UploadScan"`) {
				t.Errorf("the refused upload is not audited: %s", audit.raw)
			}
			if names := strings.Contains(audit.raw, `"run":"`); names != atEnd {
				t.Errorf("the refusal names a run = %v, want %v: %s", names, atEnd, audit.raw)
			}
			if strings.Contains(audit.raw, `"scan.uploaded"`) {
				t.Errorf("the refused upload is audited as uploaded: %s", audit.raw)
			}
		})
	}
}

// A request is in progress while the scanner that picked it up is in contact. A
// check-in without run counts as contact but not as another try.
func TestAPickedUpRequestIsInProgressWhileTheScannerIsInContact(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	f.requestScan(http.StatusAccepted, nil)
	ping := func(run bool) {
		f.expect(http.StatusOK, http.MethodPost, "/api/v1/ping", token, map[string]any{
			"version": "0.4.0", "host": "scan01", "run": run,
			"sources": []map[string]string{{"name": "tenant-one", "integration": "fake"}},
		})
	}
	check := func(when string, tries float64, inProgress any) {
		got := f.get("/api/v1/scanners/" + scannerID).body
		requests, _ := got["scan_requests"].([]any)
		request, _ := requests[0].(map[string]any)
		if request["tries"] != tries || request["in_progress"] != inProgress {
			t.Errorf("%s: tries %v, in_progress %v; want %v and %v", when, request["tries"],
				request["in_progress"], tries, inProgress)
		}
	}
	silentFor := func(interval string) {
		inWorkspaceAsOwner(t, f.access.Workspace,
			`UPDATE scanners SET last_contact_at = now() - interval '`+interval+`'`)
	}

	check("before the scanner asks", 0, nil)
	ping(false)
	check("after a check that takes nothing", 0, nil)
	ping(true)
	check("picked up", 1, true)
	silentFor("1 minute")
	check("silent for 1 minute", 1, true)
	silentFor("3 minutes")
	check("silent for 3 minutes", 1, false)
	ping(false)
	check("back in contact", 1, true)
	stream := f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1")
	if res := f.uploadAs(token, f.source, stream); res.status != http.StatusCreated {
		t.Fatalf("upload = %d: %s", res.status, res.raw)
	}
	check("uploaded", 1, nil)
}
