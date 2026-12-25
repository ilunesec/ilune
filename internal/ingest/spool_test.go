package ingest_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

func TestUploadSpoolIsRemoved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("TMPDIR holds %v (%v) after the upload, want nothing", left, err)
	}
}

func TestUploadWithoutASpoolStoresNothing(t *testing.T) {
	h := newHarness(t)
	t.Setenv("TMPDIR", t.TempDir()+"/missing")
	result := h.mustUpload(scan{records: apps(3), coverage: complete()})
	if result.Outcome != record.OutcomeFailed || !strings.Contains(result.Problem, "TMPDIR") {
		t.Errorf("result = %+v, want a failed run that names TMPDIR", result)
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:0"); presence != "missing" {
		t.Errorf("fake:0 was stored as %s", presence)
	}
}

// withTags returns a file whose tags attribute is written exactly as given, as if
// edited by hand.
func (h *harness) withTags(count int, tags []byte) []byte {
	h.t.Helper()
	var records []record.Line
	for i := range count {
		identity, _ := app(i, fmt.Sprintf("app-%d", i)).(record.Identity)
		identity.Attributes = map[string]any{"tags": []string{"placeholder"}}
		records = append(records, identity)
	}
	file := h.file(scan{records: records, coverage: complete()})
	return bytes.ReplaceAll(file, []byte(`["placeholder"]`), tags)
}

// textList returns a JSON list with no escapes.
func textList(count int, text string, length int) []byte {
	item := `"` + strings.Repeat(text, length) + `"`
	return []byte("[" + strings.Repeat(item+",", count-1) + item + "]")
}

// Each line here is under the line limit but would be over it if encoded again.
// It must still be stored.
func TestLinesThatGrowWhenEncodedAgainAreStored(t *testing.T) {
	for name, tags := range map[string][]byte{
		"angle brackets":      textList(1000, "<", 4000),
		"line separators":     textList(3000, "\u2028", 1000),
		"invalid UTF-8 bytes": textList(2000, "\xff", 3000),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			result, err := h.service.Upload(context.Background(), ingest.Upload{
				Workspace: h.workspace, Source: h.source, Actor: "test",
				Stream: bytes.NewReader(h.withTags(1, tags)),
			})
			if err != nil || result.Outcome != record.OutcomeComplete {
				t.Fatalf("result = %+v, error = %v, want a complete run", result, err)
			}
			if presence, _ := h.stored(record.TypeIdentity, "fake:0"); presence != "present" {
				t.Errorf("fake:0 was stored as %s", presence)
			}
		})
	}
}

func TestListAttributePastTheItemLimitIsRefused(t *testing.T) {
	h := &harness{t: t, clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)}
	file := h.withTags(1, textList(record.MaxListItems+1, "", 0))
	_, err := ingest.VerifyStream(bytes.NewReader(file), testMetadata())
	want := "line 2: invalid identity line: attributes.tags lists 10001 items, more than the " +
		"limit of 10000"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want it to contain %q", err, want)
	}
}
