package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// manyApps returns n identities in the apps unit.
func manyApps(n int) []record.Line {
	lines := make([]record.Line, n)
	for i := range lines {
		lines[i] = app(i, fmt.Sprintf("app-%d", i))
	}
	return lines
}

// baseline uploads 25 apps as an Operator, for thresholdUpload to drop.
func (f *inventoryFixture) baseline() {
	f.t.Helper()
	if res := f.uploadAs(aliceToken, f.source,
		f.stream(manyApps(25), record.StatusComplete, "tenant-1")); res.status != http.StatusCreated {
		f.t.Fatalf("baseline upload = %d: %s", res.status, res.raw)
	}
}

// thresholdUpload drops 24 of the 25 baseline apps and asks to override the
// deletion threshold with token. It returns the apps unit's reconciliation.
func (f *inventoryFixture) thresholdUpload(token string) string {
	f.t.Helper()
	return f.thresholdUploadThen(token, nil)
}

// thenAtEOF runs then once its stream has been read to its end.
type thenAtEOF struct {
	body *bytes.Reader
	then func()
}

func (r *thenAtEOF) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	if errors.Is(err, io.EOF) && r.then != nil {
		r.then()
		r.then = nil
	}
	return n, err
}

// thresholdUploadThen is thresholdUpload, running then once the upload's
// stream has been read, before it reconciles.
func (f *inventoryFixture) thresholdUploadThen(token string, then func()) string {
	f.t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+f.source+"/uploads?override_deletion_threshold=true",
		&thenAtEOF{
			body: bytes.NewReader(f.stream(manyApps(1), record.StatusComplete, "tenant-1")),
			then: then,
		})
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/x-ndjson")
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	res := response{status: recorder.Code, raw: recorder.Body.String()}
	_ = json.Unmarshal(recorder.Body.Bytes(), &res.body)
	if res.status != http.StatusCreated {
		f.t.Fatalf("upload = %d, want 201: %s", res.status, res.raw)
	}
	coverage, _ := res.body["coverage"].([]any)
	for _, item := range coverage {
		unit, _ := item.(map[string]any)
		if unit["unit"] == "apps/tenant" {
			reconciliation, _ := unit["reconciliation"].(string)
			return reconciliation
		}
	}
	f.t.Fatalf("upload answer has no apps unit: %s", res.raw)
	return ""
}

func (f *inventoryFixture) auditHas(text string) bool {
	f.t.Helper()
	return strings.Contains(f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken,
		nil).raw, text)
}

// Without an Operator's request, a scanner's override flag is ignored, and the
// audit log says so.
func TestAScannerCannotOverrideTheThresholdAlone(t *testing.T) {
	f := newInventoryFixture(t)
	_, token := f.newScanner()
	f.baseline()
	reconciliation := f.thresholdUpload(token)
	if reconciliation != "held_by_deletion_threshold" {
		t.Errorf("apps reconciliation = %q, want held_by_deletion_threshold", reconciliation)
	}
	if !f.auditHas(`"override_from":"scanner_ignored"`) {
		t.Error("the audit log does not say the scanner's override was ignored")
	}
}

// A scanner's upload overrides the threshold when an Operator's open scan
// request for that scanner and source asked for it, and the audit log names
// the request.
func TestAScannerOverridesTheThresholdForARequest(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	f.baseline()
	f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/scanners/"+scannerID+"/scans",
		aliceToken, map[string]any{"override_deletion_threshold": true})
	reconciliation := f.thresholdUpload(token)
	if reconciliation != "applied" {
		t.Errorf("apps reconciliation = %q, want applied", reconciliation)
	}
	if !f.auditHas(`"override_from":"scan_request:`) {
		t.Error("the audit log does not name the request the override came from")
	}
}

func TestARequestWithoutTheOverrideKeepsTheThreshold(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	f.baseline()
	f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/scanners/"+scannerID+"/scans",
		aliceToken, map[string]any{"override_deletion_threshold": false})
	reconciliation := f.thresholdUpload(token)
	if reconciliation != "held_by_deletion_threshold" {
		t.Errorf("apps reconciliation = %q, want held_by_deletion_threshold", reconciliation)
	}
}

// An Operator still overrides the threshold with the flag, and the audit log
// says the caller asked.
func TestAnOperatorOverridesTheThreshold(t *testing.T) {
	f := newInventoryFixture(t)
	f.baseline()
	reconciliation := f.thresholdUpload(aliceToken)
	if reconciliation != "applied" {
		t.Errorf("apps reconciliation = %q, want applied", reconciliation)
	}
	if !f.auditHas(`"override_from":"caller"`) {
		t.Error("the audit log does not say the caller asked for the override")
	}
}

// If an Operator cancels the request during the upload, the override no longer
// applies.
func TestACancelledRequestTakesTheOverrideBack(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	f.baseline()
	opened := f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/scanners/"+scannerID+"/scans",
		aliceToken, map[string]any{"override_deletion_threshold": true})
	requests, _ := opened.body["scan_requests"].([]any)
	var id string
	if len(requests) == 1 {
		request, _ := requests[0].(map[string]any)
		id, _ = request["id"].(string)
	}
	if id == "" {
		t.Fatalf("requested scan = %s, want its ID", opened.raw)
	}
	reconciliation := f.thresholdUploadThen(token, func() {
		f.expect(http.StatusOK, http.MethodPost, "/api/v1/scan-requests/"+id+"/cancel",
			aliceToken, nil)
	})
	if reconciliation != "held_by_deletion_threshold" {
		t.Errorf("apps reconciliation = %q, want held_by_deletion_threshold", reconciliation)
	}
	if !f.auditHas(`"override_from":"scan_request_unconfirmed:` + id + `"`) {
		t.Error("the audit log does not say the request no longer confirmed the override")
	}
}

func TestAnotherScannersRequestKeepsTheThreshold(t *testing.T) {
	f := newInventoryFixture(t)
	_, token := f.newScanner()
	other := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{"name": "ci-2", "environment": "production", "sources": []string{"tenant-one"}})
	scanner, _ := other.body["scanner"].(map[string]any)
	otherID, _ := scanner["id"].(string)
	f.baseline()
	f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/scanners/"+otherID+"/scans",
		aliceToken, map[string]any{"override_deletion_threshold": true})
	if reconciliation := f.thresholdUpload(token); reconciliation != "held_by_deletion_threshold" {
		t.Errorf("apps reconciliation = %q, want held_by_deletion_threshold", reconciliation)
	}
}
