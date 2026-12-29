package ingest_test

import (
	"bytes"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// fuzzSeeds returns good and broken scan files. It needs no database.
func fuzzSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	h := &harness{t: tb, clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)}
	tagged := app(7, "tagged").(record.Identity)
	tagged.Attributes = map[string]any{
		"tier": "gold", "tags": []string{"a", "b"},
		"owner": record.Ref{Key: "fake:owner", RefKind: record.RefHuman},
	}
	owned := record.Relationship{
		Type: record.TypeRelationship, Key: "fake:owned-1", Unit: unitApps, Rel: record.RelOwnedBy,
		From: record.Ref{Key: "fake:1"},
		To:   record.Ref{Key: "fake:owner", RefKind: record.RefHuman, DisplayName: "Ada"},
	}
	fanout := fanoutScan([]record.Unit{"secrets/*", "subscriptions/tenant"},
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete})
	fanout.records = append(fanout.records, fanoutEntry("secrets/sub-a", "fake:entry-a"))
	scans := []scan{
		{records: apps(3), coverage: complete()},
		{records: []record.Line{tagged, owned, usage(1, h.clock)}, coverage: complete()},
		{records: apps(2), coverage: complete(), warnings: 2, warningLines: []record.Warning{{
			Type: record.TypeWarning, Code: "throttled", Unit: unitApps, Message: "slow", Count: 3,
		}}},
		{records: apps(1), coverage: map[record.Unit]record.Status{
			unitApps: record.StatusComplete, unitActivity: record.StatusFailed,
		}, cancelled: true},
		fanout,
		{records: apps(1), coverage: complete(), noTrailer: true},
		{records: apps(1), coverage: complete(), wrongCount: true},
		{records: apps(1), coverage: complete(), wrongWarnings: true},
		{records: apps(1), coverage: complete(), late: apps(1)},
	}
	seeds := make([][]byte, 0, len(scans))
	for _, s := range scans {
		seeds = append(seeds, h.file(s))
	}
	return seeds
}

// FuzzVerifyStream checks that verification never panics. For a file it accepts:
//   - every line must decode on its own
//   - the kept records must be the file's data records that are stored, in
//     order, with long text cut
//   - the counts must match the trailer
func FuzzVerifyStream(f *testing.F) {
	for _, seed := range fuzzSeeds(f) {
		f.Add(seed)
	}
	f.Add([]byte{})
	f.Add([]byte("\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		verified, err := ingest.VerifyStream(bytes.NewReader(data), testMetadata())
		if err != nil {
			return
		}
		lines := decodeEach(t, data)
		if !reflect.DeepEqual(lines[0], verified.Header) {
			t.Fatalf("the header is %#v, but the file's first line is %#v", verified.Header,
				lines[0])
		}
		trailer, ok := lines[len(lines)-1].(record.Trailer)
		if !ok {
			t.Fatalf("accepted a file whose last line is a %s", lines[len(lines)-1].LineType())
		}
		checkKept(t, lines, verified)
		checkTallies(t, lines, trailer, verified)
	})
}

func decodeEach(t *testing.T, data []byte) []record.Line {
	t.Helper()
	data = bytes.TrimSuffix(data, []byte("\n"))
	var lines []record.Line
	for raw := range bytes.SplitSeq(data, []byte("\n")) {
		line, err := record.Decode(bytes.TrimSuffix(raw, []byte("\r")))
		if err != nil {
			t.Fatalf("accepted a file with a line Decode refuses: %v", err)
		}
		lines = append(lines, line)
	}
	return lines
}

func checkKept(t *testing.T, lines []record.Line, verified ingest.Verified) {
	t.Helper()
	var want []record.Line
	for _, line := range lines {
		switch line.(type) {
		case record.Header, record.Coverage, record.Warning, record.Trailer:
		default:
			if ingest.Stored(line) {
				want = append(want, record.Bounded(line))
			}
		}
	}
	if len(want) != len(verified.Spooled) {
		t.Fatalf("kept %d records, but the file holds %d", len(verified.Spooled), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(want[i], verified.Spooled[i]) {
			t.Fatalf("kept record %d as %#v, want %#v", i, verified.Spooled[i], want[i])
		}
	}
}

func checkTallies(
	t *testing.T, lines []record.Line, trailer record.Trailer, verified ingest.Verified,
) {
	t.Helper()
	counts := map[record.Type]int{}
	warnings := new(big.Int)
	for _, line := range lines {
		if warning, ok := line.(record.Warning); ok {
			warnings.Add(warnings, big.NewInt(int64(warning.Count)))
		}
		counts[line.LineType()]++
	}
	for _, recordType := range []record.Type{
		record.TypeIdentity, record.TypeCredential, record.TypeSecretEntry,
		record.TypeRelationship, record.TypeUsage,
	} {
		count := verified.Counts[recordType]
		if counts[recordType] != count || trailer.Records[recordType] != count {
			t.Fatalf("counted %d %s records; the file holds %d and its trailer says %d",
				count, recordType, counts[recordType], trailer.Records[recordType])
		}
	}
	if !warnings.IsInt64() || warnings.Int64() != int64(trailer.Warnings) {
		t.Fatalf("accepted %s warnings in the file against %d in the trailer", warnings,
			trailer.Warnings)
	}
}
