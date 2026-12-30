package ingest_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

const unitSecrets record.Unit = "secrets/sub-1"

func secretEntry(name, expiry string) record.Line {
	return record.SecretEntry{
		Type: record.TypeSecretEntry, Key: "fake:" + name, Unit: unitSecrets,
		Kind: "fake.secret", Class: record.ClassSecret, DisplayName: name,
		Store: record.Ref{Key: "fake:store", RefKind: record.RefResource},
		State: record.CredentialActive, Expiry: expiry,
	}
}

func secretsScan(lines ...record.Line) scan {
	return scan{
		records: lines, scope: []record.Unit{unitSecrets},
		extra: []record.Assertion{asserted(unitSecrets, record.StatusComplete)},
	}
}

func (h *harness) holds(key, condition string) bool {
	h.t.Helper()
	return h.exists(`SELECT 1 FROM records WHERE workspace_id = $1 AND key = $2 AND `+condition,
		h.workspace, key)
}

func TestADateThatCannotBeUsedIsStoredAsUnknown(t *testing.T) {
	longFraction := "2030-01-01T00:00:00." + strings.Repeat("1", 200) + "Z"
	stored := map[string]struct{ sent, want string }{
		"year-0":        {"0000-01-01T00:00:00Z", "unknown"},
		"year-1":        {"0001-01-01T00:00:00Z", "unknown"},
		"year-10000":    {"9999-12-31T23:00:00-05:00", "unknown"},
		"rounds-up":     {"9999-12-31T23:59:59.9999999Z", "unknown"},
		"offset":        {"2030-01-01T00:00:00+20:00", "2029-12-31T04:00:00Z"},
		"comma":         {"2030-01-01T00:00:00,5Z", "2030-01-01T00:00:00.5Z"},
		"long-fraction": {longFraction, "2030-01-01T00:00:00.111111111Z"},
		"as-written":    {"2030-01-01T00:00:00.500Z", "2030-01-01T00:00:00.500Z"},
		"never":         {"none", "none"},
	}
	var lines []record.Line
	for name, expiry := range stored {
		lines = append(lines, secretEntry(name, expiry.sent))
	}
	h := newHarness(t)
	first := h.mustUpload(secretsScan(lines...))

	for name, expiry := range stored {
		if !h.holds("fake:"+name, "content->>'expiry' = '"+expiry.want+"'") {
			t.Errorf("%s: the stored expiry is not %q", name, expiry.want)
		}
		if expiry.want != "unknown" && expiry.want != "none" &&
			!h.holds("fake:"+name, "pg_input_is_valid(content->>'expiry', 'timestamptz')") {
			t.Errorf("%s: PostgreSQL cannot read the stored expiry", name)
		}
	}
	want := []record.Warning{{
		Type: record.TypeWarning, Code: "unreadable_date", Unit: unitSecrets, Count: 4,
		Message: "dates that Ilune cannot use were stored as unknown",
	}}
	if !slices.Equal(first.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", first.Warnings, want)
	}
	if first.Outcome != record.OutcomeCompleteWithWarnings {
		t.Errorf("outcome = %s", first.Outcome)
	}
	if got := unitResult(first, unitSecrets).Status; got != record.StatusComplete {
		t.Errorf("the area is %s, want complete", got)
	}
	second := h.mustUpload(secretsScan(lines...))
	if got := h.events(second.Run); len(got) != 0 {
		t.Errorf("the same dates again produced events %v", got)
	}
}

func TestACreationDateThatCannotBeUsedIsLeftOut(t *testing.T) {
	h := newHarness(t)
	old := app(0, "no-date").(record.Identity)
	never := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	old.CreatedAt = &never
	offset := app(1, "offset").(record.Identity)
	east := time.Date(2020, 1, 1, 20, 0, 0, 0, time.FixedZone("", 20*60*60))
	offset.CreatedAt = &east
	h.mustUpload(scan{records: []record.Line{old, offset}, coverage: complete()})

	if !h.holds("fake:0", "NOT content ? 'created_at'") {
		t.Error("a creation date in year 0 was stored")
	}
	if !h.holds("fake:1", "content->>'created_at' = '2020-01-01T00:00:00Z'") {
		t.Error("the creation date with a large offset is not stored in UTC")
	}
}

// A last use that cannot be used must not read as "not used": the identity gets
// no stale finding and its use is not measured, also when an earlier scan had
// recorded a use.
func TestALastUseThatCannotBeUsedLeavesUseNotMeasured(t *testing.T) {
	placeholder := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, earlierScan := range map[string]bool{"first scan": false, "after a use": true} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if earlierScan {
				h.mustUpload(scan{
					records:  append(apps(2), usage(0, h.clock), usage(1, h.clock)),
					coverage: complete(),
				})
			}
			// The other identity's usage keeps the deletion threshold from holding
			// the area.
			result := h.mustUpload(scan{
				records:  append(apps(2), usage(0, placeholder), usage(1, h.clock)),
				coverage: complete(),
			})
			h.wantUseNotMeasured(result)
		})
	}
}

// If the threshold holds the area, the earlier use stays.
func TestAHeldAreaKeepsTheEarlierUse(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: append(apps(1), usage(0, h.clock)), coverage: complete()})
	result := h.mustUpload(scan{
		records:  append(apps(1), usage(0, time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC))),
		coverage: complete(),
	})
	held := ingest.ReconciliationHeldByThreshold
	if got := unitResult(result, unitActivity).Reconciliation; got != held {
		t.Errorf("reconciliation = %s", got)
	}
	if !h.exists(`SELECT 1 FROM identity_facts WHERE workspace_id = $1 AND key = 'fake:0'
		AND use_state = 'recent'`, h.workspace) {
		t.Error("the earlier use is not kept")
	}
}

func (h *harness) wantUseNotMeasured(result ingest.Result) {
	h.t.Helper()
	if h.exists(`SELECT 1 FROM findings WHERE workspace_id = $1 AND check_id = 'stale'`,
		h.workspace) {
		h.t.Error("the identity has a stale finding")
	}
	if !h.exists(`SELECT 1 FROM identity_facts WHERE workspace_id = $1 AND key = 'fake:0'
		AND usage IS NULL AND last_used_at IS NULL AND use_state = 'not_measured'`, h.workspace) {
		h.t.Error("the identity's use is not shown as not measured")
	}
	if len(result.Warnings) != 1 || result.Warnings[0].Unit != unitActivity {
		h.t.Errorf("warnings = %+v, want one for %s", result.Warnings, unitActivity)
	}
}
