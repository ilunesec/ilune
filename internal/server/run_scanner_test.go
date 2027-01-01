package server_test

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// uploadedBy uploads a run of the fixture's source and returns it.
func (f *inventoryFixture) uploadedBy(token string) map[string]any {
	f.t.Helper()
	return f.uploadFrom(token, "",
		f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1"))
}

// runIDs returns the IDs and scanner IDs of GET /runs with the query.
func (f *inventoryFixture) runIDs(query string) (ids, scanners []any) {
	f.t.Helper()
	listed := f.get("/api/v1/runs" + query)
	runs, _ := listed.body["runs"].([]any)
	for _, one := range runs {
		run, _ := one.(map[string]any)
		ids, scanners = append(ids, run["id"]), append(scanners, run["scanner_id"])
	}
	return ids, scanners
}

// A run names the scanner whose token uploaded it, also after the token is
// replaced or revoked and the scanner retired. Another scanner's runs of the
// same source are told apart.
func TestARunNamesItsScanner(t *testing.T) {
	f := newInventoryFixture(t)
	first, firstToken := f.newScanner()
	second := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{"name": "other", "environment": "production", "sources": []string{"tenant-one"}})
	secondScanner, _ := second.body["scanner"].(map[string]any)
	secondIssued, _ := second.body["token"].(map[string]any)
	secondID, _ := secondScanner["id"].(string)
	secondToken, _ := secondIssued["token"].(string)

	mine := f.uploadedBy(firstToken)
	theirs := f.uploadedBy(secondToken)
	if mine["scanner_id"] != first || theirs["scanner_id"] != secondID {
		t.Errorf("uploads name %v and %v, want %s and %s",
			mine["scanner_id"], theirs["scanner_id"], first, secondID)
	}

	path := "/api/v1/scanners/" + first
	f.expect(http.StatusCreated, http.MethodPost, path+"/token", aliceToken,
		map[string]any{"revoke_earlier_tokens": true})
	f.expect(http.StatusNoContent, http.MethodDelete, path, aliceToken, nil)

	id, _ := mine["id"].(string)
	if got := f.get("/api/v1/runs/" + id); got.body["scanner_id"] != first {
		t.Errorf("after replace and retire, GET /runs/{id} = %v, want %s", got.body["scanner_id"], first)
	}
	for _, query := range []string{"", "?source_id=" + f.source} {
		_, scanners := f.runIDs(query)
		if !reflect.DeepEqual(scanners, []any{secondID, first}) {
			t.Errorf("GET /runs%s scanners = %v, want %s then %s", query, scanners, secondID, first)
		}
	}
	// The older run is found, although a newer one of another scanner is before it.
	for _, query := range []string{
		"?limit=1&scanner_id=" + first,
		"?limit=1&source_id=" + f.source + "&scanner_id=" + first,
	} {
		ids, _ := f.runIDs(query)
		if !reflect.DeepEqual(ids, []any{mine["id"]}) {
			t.Errorf("GET /runs%s = %v, want only %v", query, ids, mine["id"])
		}
	}
}

// A person's upload, and one with an API token that is no scanner's, has no
// scanner.
func TestARunWithoutAScanner(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, _ := f.newScanner()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
		map[string]any{"name": "script", "role": "operator"})
	apiToken, _ := created.body["token"].(string)

	for who, token := range map[string]string{"a person": aliceToken, "an API token": apiToken} {
		if run := f.uploadedBy(token); run["scanner_id"] != nil {
			t.Errorf("%s: scanner_id = %v, want none", who, run["scanner_id"])
		}
	}
	if ids, _ := f.runIDs("?scanner_id=" + scannerID); len(ids) != 0 {
		t.Errorf("runs of a scanner that uploaded none = %v", ids)
	}
}
