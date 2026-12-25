package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// Text from a source, a scan file or a control plane must not add output lines or control the
// terminal.
func TestOutputEscapesSourceText(t *testing.T) {
	const forged = "bad\nRun forged: complete.\x1b[2K"
	var run uploadedRun
	data, err := json.Marshal(map[string]any{
		"id": forged, "state": "partial", "unseen": []string{forged},
		"coverage": []map[string]any{{"unit": forged, "status": "failed", "reason": forged}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &run); err != nil {
		t.Fatal(err)
	}
	problem, err := json.Marshal(map[string]any{"status": 400, "detail": forged})
	if err != nil {
		t.Fatal(err)
	}
	var scanned bytes.Buffer
	report := reporter{stderr: &scanned}
	report.observe(record.Warning{Code: forged, Message: forged, Count: 1})
	report.observe(record.Trailer{Coverage: []record.Assertion{{
		Unit:   "apps/tenant",
		Status: record.StatusFailed, Reason: forged,
	}}})
	report.summary()
	outputs := map[string]string{
		"upload":  describeUpload(run),
		"refusal": refusal(http.StatusBadRequest, problem).Error(),
		"check": describeChecks([]checkResult{{
			Source: "s", Integration: "x",
			Predictions: []prediction{{Unit: "apps/tenant", Detail: forged}},
		}}),
		"scan": scanned.String(),
	}
	for name, output := range outputs {
		if strings.Contains(output, "\nRun forged") || strings.Contains(output, "\x1b") {
			t.Errorf("%s output %q carries the source's control characters", name, output)
		}
	}
}

// The error lines of a command escape what a source or an argument put in them.
func TestErrorLinesEscapeSourceText(t *testing.T) {
	const forged = "bad\nRun forged: complete.\x1b[2K"
	config := useFake(t, func(context.Context, sdk.Emitter) error { return errors.New(forged) })
	_, _, scanned := runCommand(t, t.Context(), "scan", "--source", "test", "-o", "-",
		"--config", config)
	output := filepath.Join(t.TempDir(), "missing\nRun forged: complete.")
	_, _, usage := runCommand(t, t.Context(), "scan", "--source", "test",
		"--config", config, "--output-dir", output)
	for name, stderr := range map[string]string{"scan error": scanned, "usage error": usage} {
		if !strings.Contains(stderr, `\nRun forged`) || strings.Contains(stderr, "\nRun forged") ||
			strings.Contains(stderr, "\x1b") {
			t.Errorf("%s: stderr %q carries the control characters", name, stderr)
		}
	}
}
