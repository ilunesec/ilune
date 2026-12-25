package ingest_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

func (h *harness) runDetails(run ingest.Result) (ingest.Statistics, []db.ListRunWarningsRow) {
	h.t.Helper()
	var stats ingest.Statistics
	var warnings []db.ListRunWarningsRow
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		row, err := q.GetRunByID(context.Background(), run.Run)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(row.Statistics, &stats); err != nil {
			return err
		}
		warnings, err = q.ListRunWarnings(context.Background(), run.Run)
		return err
	})
	if err != nil {
		h.t.Fatalf("read the run: %v", err)
	}
	return stats, warnings
}

func warning(code string, unit record.Unit, count int) record.Warning {
	return record.Warning{
		Type: record.TypeWarning, Code: code, Unit: unit, Message: code + " happened", Count: count,
	}
}

func TestRunKeepsWarningsAndStatistics(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})
	result := h.mustUpload(scan{
		records:  []record.Line{app(0, "renamed"), app(1, "app-1"), app(5, "new")},
		coverage: complete(),
		warningLines: []record.Warning{
			warning("throttled", unitApps, 2), warning("truncated", "", 1),
		},
	})
	stats, warnings := h.runDetails(result)
	want := ingest.Statistics{
		Records: map[record.Type]int{
			record.TypeIdentity: 3, record.TypeCredential: 0, record.TypeSecretEntry: 0,
			record.TypeRelationship: 0, record.TypeUsage: 0,
		},
		Appeared: 1, Changed: 1, Absent: 1, Warnings: 3,
	}
	if !reflect.DeepEqual(stats, want) || !reflect.DeepEqual(result.Statistics, want) {
		t.Errorf("statistics = %+v stored, %+v returned; want %+v", stats, result.Statistics, want)
	}
	if len(warnings) != 2 || warnings[0].Code != "throttled" || warnings[0].Count != 2 ||
		warnings[0].Unit.String != string(unitApps) || warnings[1].Code != "truncated" ||
		warnings[1].Unit.Valid {
		t.Errorf("warnings = %+v, want throttled on apps then truncated without a unit", warnings)
	}
}

func TestRunKeepsAtMostAThousandWarnings(t *testing.T) {
	h := newHarness(t)
	lines := make([]record.Warning, 1001)
	for i := range lines {
		lines[i] = warning(fmt.Sprintf("w%d", i), unitApps, 1)
	}
	result := h.mustUpload(scan{records: apps(1), coverage: complete(), warningLines: lines})
	stats, warnings := h.runDetails(result)
	if len(warnings) != 1000 || warnings[999].Code != "w999" || stats.Warnings != 1001 {
		t.Errorf("%d warnings kept, the last %q, %d counted; want 1000, w999, 1001",
			len(warnings), warnings[len(warnings)-1].Code, stats.Warnings)
	}
}

func TestRunWithoutWarnings(t *testing.T) {
	h := newHarness(t)
	stats, warnings := h.runDetails(h.mustUpload(scan{records: apps(2), coverage: complete()}))
	if len(warnings) != 0 || stats.Records[record.TypeIdentity] != 2 {
		t.Errorf("warnings %v, statistics %+v; want none and 2 identities", warnings, stats)
	}
}

// Attributes of every type are accepted after they are decoded from JSON.
func TestUploadKeepsDeclaredAttributes(t *testing.T) {
	h := newHarness(t)
	identity := app(1, "tagged").(record.Identity)
	identity.Attributes = map[string]any{
		"tier": "gold", "tags": []string{"a", "b"},
		"owner": record.Ref{Key: "fake:owner", RefKind: record.RefHuman},
	}
	result := h.mustUpload(scan{records: []record.Line{identity}, coverage: complete()})
	if result.Outcome != record.OutcomeComplete {
		t.Errorf("result = %+v, want complete", result)
	}
}

// Text that is too long is cut, not refused.
func TestUploadTruncatesLongText(t *testing.T) {
	h := newHarness(t)
	long := strings.Repeat("é", record.MaxTextLength+904)
	result := h.mustUpload(scan{
		records: []record.Line{app(1, long)}, coverage: complete(),
		warningLines: []record.Warning{{
			Type: record.TypeWarning, Code: "slow", Message: long, Count: 1,
		}},
	})
	if result.Outcome != record.OutcomeCompleteWithWarnings {
		t.Fatalf("result = %+v, want the upload stored", result)
	}
	_, warnings := h.runDetails(result)
	if got := utf8.RuneCountInString(warnings[0].Message); got != record.MaxTextLength {
		t.Errorf("stored warning has %d characters, want %d", got, record.MaxTextLength)
	}
	var content struct {
		DisplayName string `json:"display_name"`
	}
	ctx := context.Background()
	err := h.store.InWorkspace(ctx, h.workspace, func(q *db.Queries) error {
		source, err := q.GetSourceByName(ctx, h.source)
		if err != nil {
			return err
		}
		row, err := q.GetRecord(ctx, db.GetRecordParams{
			SourceID: source.ID, RecordType: string(record.TypeIdentity), Key: "fake:1",
		})
		if err != nil {
			return err
		}
		return json.Unmarshal(row.Content, &content)
	})
	if err != nil {
		t.Fatalf("read the record: %v", err)
	}
	name := content.DisplayName
	if got := utf8.RuneCountInString(name); got != record.MaxTextLength {
		t.Errorf("stored display name has %d characters, want %d", got, record.MaxTextLength)
	}
}
