package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// uploadFrom uploads a stream with a token and User-Agent, as a client at
// httptest's default address, 192.0.2.1.
func (f *inventoryFixture) uploadFrom(token, agent string, data []byte) map[string]any {
	f.t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+f.source+"/uploads", bytes.NewReader(data))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/x-ndjson")
	request.Header.Set("User-Agent", agent)
	request.Header.Set("X-Forwarded-For", "198.51.100.66")
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		f.t.Fatalf("upload = %d: %s", recorder.Code, recorder.Body.String())
	}
	var run map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &run); err != nil {
		f.t.Fatalf("decode the uploaded run: %v", err)
	}
	return run
}

// jsonOf turns a value into the generic form a decoded answer has.
func jsonOf(t *testing.T, value any) any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return generic
}

// Ilune records what it saw (address and client) apart from what the scanner
// reported (host and CI job). Without a trusted proxy, a forwarded address is
// ignored.
func TestAnUploadRecordsItsOrigin(t *testing.T) {
	f := newInventoryFixture(t)
	f.origin = &record.ScanOrigin{
		Hostname: "build-agent-03", CIJobURL: "https://github.com/acme/infra/actions/runs/123",
	}
	_, token := f.newScanner()
	uploaded := f.uploadFrom(token, "ilune/1.2.3 (linux; arm64)",
		f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1"))

	want := jsonOf(t, map[string]any{
		"seen":     map[string]any{"address": "192.0.2.1", "client": "ilune/1.2.3 (linux; arm64)"},
		"reported": map[string]any{"host": f.origin.Hostname, "ci_job_url": f.origin.CIJobURL},
	})
	if !reflect.DeepEqual(uploaded["origin"], want) {
		t.Errorf("uploaded run origin = %v, want %v", uploaded["origin"], want)
	}
	if uploaded["actor_name"] != "scanner ci" {
		t.Errorf("uploaded run actor_name = %v, want the token's name", uploaded["actor_name"])
	}

	id, _ := uploaded["id"].(string)
	got := f.get("/api/v1/runs/" + id)
	listed := f.get("/api/v1/runs")
	first, _ := listed.body["runs"].([]any)[0].(map[string]any)
	for name, run := range map[string]map[string]any{"GET /runs/{id}": got.body, "GET /runs": first} {
		if !reflect.DeepEqual(run["origin"], want) || run["actor_name"] != "scanner ci" {
			t.Errorf("%s: origin %v, actor_name %v; want %v and ci", name, run["origin"],
				run["actor_name"], want)
		}
	}

	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	var detail map[string]any
	for _, event := range audit.body["events"].([]any) {
		if e := event.(map[string]any); e["action"] == "scan.uploaded" {
			detail, _ = e["detail"].(map[string]any)
		}
	}
	if !reflect.DeepEqual(detail["origin"], want) {
		t.Errorf("scan.uploaded detail origin = %v, want %v", detail["origin"], want)
	}
}

// A scan file that reports nothing still gets what the control plane saw,
// and a person's upload is named after them.
func TestAnUploadWithoutAReportedOrigin(t *testing.T) {
	f := newInventoryFixture(t)
	run := f.uploadFrom(aliceToken, "",
		f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1"))
	want := jsonOf(t, map[string]any{"seen": map[string]any{"address": "192.0.2.1"}})
	if !reflect.DeepEqual(run["origin"], want) {
		t.Errorf("origin = %v, want only the address Ilune saw: %v", run["origin"], want)
	}
	if run["actor_name"] != "Alice" {
		t.Errorf("actor_name = %v, want Alice", run["actor_name"])
	}
}
