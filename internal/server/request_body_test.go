package server_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/server"
)

const secretMarker = "SECRET-VALUE-MUST-NEVER-APPEAR"

func TestAnUnknownFieldIsRefused(t *testing.T) {
	f := newInventoryFixture(t)
	var logs bytes.Buffer
	f.handler = mustNew(t, server.Config{
		Database: f.access.Store, Access: f.access, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	_, scanner := f.newScanner()
	long := strings.Repeat("a", 5000)
	cases := map[string]struct {
		method, path, token, body, field string
	}{
		"misspelled": {
			http.MethodPost, "/api/v1/tokens", aliceToken,
			`{"name": "ci", "expires_at": "` + secretMarker + `"}`, "expires_at",
		},
		"nested": {
			http.MethodPost, "/api/v1/ping", scanner,
			`{"version": "1", "host": "h", "sources": [{"name": "n", "integration": "fake",
				"tenant": "` + secretMarker + `"}]}`, "tenant",
		},
		"optional body": {
			http.MethodPost, "/api/v1/sources/" + f.source + "/scans", aliceToken,
			`{"override": true}`, "override",
		},
		"very long name": {
			http.MethodPost, "/api/v1/tokens", aliceToken, `{"` + long + `": 1}`, long[:64] + "...",
		},
	}
	for name, c := range cases {
		res := f.expect(http.StatusBadRequest, c.method, c.path, c.token, json.RawMessage(c.body))
		detail, _ := res.body["detail"].(string)
		if !strings.Contains(detail, `unknown field "`+c.field+`"`) {
			t.Errorf("%s: detail = %.300q, want it to name %.80q", name, detail, c.field)
		}
		if len(res.raw) > 300 {
			t.Errorf("%s: the answer is %d bytes long", name, len(res.raw))
		}
		if strings.Contains(res.raw+logs.String(), secretMarker) {
			t.Errorf("%s: the field's value was repeated", name)
		}
	}
	if tokens := f.get("/api/v1/tokens"); strings.Contains(tokens.raw, `"name":"ci"`) {
		t.Errorf("tokens = %s, want none made by a refused request", tokens.raw)
	}
}

func TestKnownFieldsAndOptionalBodiesAreAccepted(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/tokens", aliceToken,
		map[string]any{"name": "ci", "expires_in_days": 7})
	// Responses are still streamed as before, each ending in a newline.
	if !strings.HasSuffix(created.raw, "}\n") {
		t.Errorf("answer = %q, want it to end in a newline", created.raw)
	}
	f.expect(http.StatusAccepted, http.MethodPost, "/api/v1/sources/"+f.source+"/scans",
		aliceToken, nil)
}
