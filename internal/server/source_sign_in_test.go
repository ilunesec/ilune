package server_test

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// checkFixture is a fixture with a scanner for its one source.
type checkFixture struct {
	*inventoryFixture
	scanner, token string
}

func newCheckFixture(t *testing.T) checkFixture {
	t.Helper()
	f := newInventoryFixture(t)
	scanner, token := f.newScanner()
	return checkFixture{inventoryFixture: f, scanner: scanner, token: token}
}

func (f checkFixture) pingSource(status int, signIn map[string]any) {
	source := map[string]any{"name": "tenant-one", "integration": "fake"}
	if signIn != nil {
		source["sign_in"] = signIn
	}
	f.expect(status, http.MethodPost, "/api/v1/ping", f.token, map[string]any{
		"version": "0.4.0", "host": "scan01", "sources": []any{source},
	})
}

// signIn returns the source's result and when it was checked, or "" and the
// zero time if Ilune has none.
func (f checkFixture) signIn() (string, time.Time) {
	f.t.Helper()
	got := f.get("/api/v1/scanners/" + f.scanner).body
	sources, _ := got["sources"].([]any)
	source, _ := sources[0].(map[string]any)
	signIn, ok := source["sign_in"].(map[string]any)
	if !ok {
		return "", time.Time{}
	}
	result, _ := signIn["result"].(string)
	text, _ := signIn["checked_at"].(string)
	checked, err := time.Parse(time.RFC3339, text)
	if err != nil {
		f.t.Fatalf("checked_at = %q: %v", text, err)
	}
	return result, checked
}

func (f checkFixture) expectSignIn(when, want string) time.Time {
	f.t.Helper()
	got, checked := f.signIn()
	if got != want {
		f.t.Errorf("%s: sign_in = %q, want %q", when, got, want)
	}
	return checked
}

// A check-in reports a sign-in result, and one without a result, as from an
// older scanner or a check-in during a scan, keeps it.
func TestAPingReportsTheSignIn(t *testing.T) {
	f := newCheckFixture(t)
	f.pingSource(http.StatusOK, nil)
	f.expectSignIn("never tested", "")
	f.pingSource(http.StatusOK, map[string]any{"result": "sign_in_failed", "age_seconds": 60})
	checked := f.expectSignIn("reported", "sign_in_failed")
	if age := time.Since(checked); age < time.Minute || age > 2*time.Minute {
		t.Errorf("checked %s ago, want the age the scanner sent", age)
	}
	f.pingSource(http.StatusOK, nil)
	f.expectSignIn("after a ping without it", "sign_in_failed")
	f.pingSource(http.StatusOK, map[string]any{"result": "signed_in", "age_seconds": 600})
	f.expectSignIn("an older result", "sign_in_failed")
	f.pingSource(http.StatusOK, map[string]any{"result": "unreachable", "age_seconds": 0})
	f.expectSignIn("a newer result", "unreachable")
}

// Only the fixed words are accepted, so nothing from a source can be stored.
func TestAPingRefusesAnUnknownSignInResult(t *testing.T) {
	f := newCheckFixture(t)
	for _, signIn := range []map[string]any{
		{"result": secretMarker, "age_seconds": 0},
		{"result": "signed_in", "age_seconds": -1},
		{"result": "signed_in", "age_seconds": 86401},
		{"result": "signed_in", "age_seconds": 0, "detail": secretMarker},
	} {
		f.pingSource(http.StatusBadRequest, signIn)
	}
	f.expectSignIn("after refused reports", "")
}

// streamOfBothAreas is a scan whose two areas ended alike.
func (f checkFixture) streamOfBothAreas(status record.Status, reason string) []byte {
	f.t.Helper()
	area := record.Assertion{Status: status, Reason: reason}
	return f.streamOfAreas(area, area)
}

// streamOfAreas is a scan whose two areas ended as apps and activity say.
func (f checkFixture) streamOfAreas(apps, activity record.Assertion) []byte {
	f.t.Helper()
	apps.Unit, activity.Unit = unitApps, unitActivity
	assertions := []record.Assertion{apps, activity}
	lines := []record.Line{record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: "fake", Version: "1.0.0"}, Runtime: "test",
		Source: map[string]string{"tenant_id": "tenant-1"},
		Scope:  []record.Unit{unitApps, unitActivity}, StartedAt: f.clock,
	}}
	for _, assertion := range assertions {
		lines = append(lines, record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	lines = append(lines, record.Trailer{
		Type: record.TypeTrailer, Records: map[record.Type]int{}, Coverage: assertions,
		FinishedAt: f.clock.Add(time.Minute), Outcome: record.OutcomeComplete,
	})
	f.clock = f.clock.Add(time.Hour)
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	for _, line := range lines {
		if err := encoder.Encode(line); err != nil {
			f.t.Fatalf("encode: %v", err)
		}
	}
	return out.Bytes()
}

// lastRunBroke reports whether Ilune says why the source's latest run failed.
// It does for a stream it could not verify, not for one whose areas failed.
func (f checkFixture) lastRunBroke() bool {
	f.t.Helper()
	sources, _ := f.get("/api/v1/health").body["sources"].([]any)
	source, _ := sources[0].(map[string]any)
	problem, _ := source["problem"].(string)
	return problem != ""
}

// An upload shows a sign-in only as far as its areas prove it, and a result
// found before the upload never replaces the upload's.
func TestAnUploadUpdatesTheSignIn(t *testing.T) {
	f := newCheckFixture(t)
	// The uploads' scans end before now. Whole seconds, so that the database keeps them exactly.
	f.clock = time.Now().UTC().Truncate(time.Second).Add(-10 * time.Hour)
	upload := func(status record.Status, reason string) {
		data := f.streamOfBothAreas(status, reason)
		if res := f.uploadAs(f.token, f.source, data); res.status != http.StatusCreated {
			t.Fatalf("upload = %d: %s", res.status, res.raw)
		}
	}
	upload(record.StatusFailed, "provider_error")
	f.expectSignIn("a scan that proves nothing", "")
	upload(record.StatusFailed, "sign_in_failed")
	failed := f.expectSignIn("a failed sign-in", "sign_in_failed")
	upload(record.StatusSkipped, "permission_missing")
	if checked := f.expectSignIn("nothing read", "sign_in_failed"); !checked.Equal(failed) {
		t.Errorf("checked_at moved to %s without proof", checked)
	}
	upload(record.StatusPartial, "throttled")
	f.expectSignIn("partly read", "signed_in")
	upload(record.StatusFailed, "sign_in_failed")
	upload(record.StatusComplete, "")
	f.expectSignIn("read completely", "signed_in")
	broken := f.streamOfBothAreas(record.StatusFailed, "sign_in_failed")
	broken = broken[:bytes.LastIndexByte(broken[:len(broken)-1], '\n')+1] // without its trailer
	res := f.uploadAs(f.token, f.source, broken)
	if res.status != http.StatusCreated || res.body["state"] != "failed" || !f.lastRunBroke() {
		t.Fatalf("broken upload = %d %s, want it stored as failed", res.status, res.raw)
	}
	f.expectSignIn("after a broken upload", "signed_in")
	f.pingSource(http.StatusOK, map[string]any{"result": "sign_in_failed", "age_seconds": 21600})
	f.expectSignIn("a check from before the upload", "signed_in")
	f.pingSource(http.StatusOK, map[string]any{"result": "unreachable", "age_seconds": 0})
	upload(record.StatusComplete, "")
	f.expectSignIn("a scan that ended before the check", "unreachable")
	inWorkspaceAsOwner(t, f.access.Workspace, `UPDATE scanner_sources SET sign_in_checked_at = '`+
		f.clock.Add(time.Minute).Format(time.RFC3339Nano)+`'`)
	upload(record.StatusComplete, "")
	f.expectSignIn("a scan that ended at the check's time", "signed_in")
}

// A scan that reached none of its areas shows that the source is unreachable.
// If any area failed another way, the scan proves nothing about that.
func TestAnUploadShowsAnUnreachableSource(t *testing.T) {
	f := newCheckFixture(t)
	f.clock = time.Now().UTC().Truncate(time.Second).Add(-5 * time.Hour)
	down := record.Assertion{Status: record.StatusFailed, Reason: fetch.ReasonUnreachable}
	other := record.Assertion{Status: record.StatusFailed, Reason: "provider_error"}
	upload := func(apps, activity record.Assertion) {
		data := f.streamOfAreas(apps, activity)
		if res := f.uploadAs(f.token, f.source, data); res.status != http.StatusCreated {
			t.Fatalf("upload = %d: %s", res.status, res.raw)
		}
	}
	upload(down, other)
	f.expectSignIn("one area unreachable", "")
	read := record.Assertion{Status: record.StatusComplete}
	upload(read, read)
	upload(other, down)
	f.expectSignIn("a mix after a success", "signed_in")
	upload(down, down)
	f.expectSignIn("every area unreachable", "unreachable")
}

// A scanner's clock can be hours ahead. Its upload's result is dated no later
// than the upload, so a later test still replaces it.
func TestAFastScannerClockDoesNotPinTheSignIn(t *testing.T) {
	f := newCheckFixture(t)
	f.clock = time.Now().UTC().Truncate(time.Second).Add(5 * time.Hour)
	data := f.streamOfBothAreas(record.StatusComplete, "")
	if res := f.uploadAs(f.token, f.source, data); res.status != http.StatusCreated {
		t.Fatalf("upload = %d: %s", res.status, res.raw)
	}
	if checked := f.expectSignIn("uploaded", "signed_in"); checked.After(time.Now()) {
		t.Errorf("checked_at = %s, which has not come yet", checked)
	}
	f.pingSource(http.StatusOK, map[string]any{"result": "sign_in_failed", "age_seconds": 0})
	f.expectSignIn("a test after the upload", "sign_in_failed")
}
