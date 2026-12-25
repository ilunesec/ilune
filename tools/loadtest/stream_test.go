package main

import (
	"bufio"
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/connectors/entra"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

var (
	small = shape{identities: 200, records: 2000, seed: 7}
	day   = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
)

// scanLines writes one scan of the shape and decodes it back, as ingestion would.
func scanLines(t *testing.T, s shape, scan int) ([]record.Line, written) {
	t.Helper()
	var buf bytes.Buffer
	got, err := writeScan(&buf, s, scan, day)
	if err != nil {
		t.Fatalf("writeScan: %v", err)
	}
	var lines []record.Line
	scanner := bufio.NewScanner(&buf)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line, err := record.Decode(scanner.Bytes())
		if err != nil {
			t.Fatalf("line %d does not decode: %v\n%s", len(lines)+1, err, scanner.Text())
		}
		lines = append(lines, line)
	}
	return lines, got
}

// facts are the parts of a data line the connector's declaration constrains.
type facts struct {
	key, kind  string
	unit       record.Unit
	rel        record.Rel
	attributes map[string]any
}

func factsOf(t *testing.T, line record.Line) facts {
	t.Helper()
	switch l := line.(type) {
	case record.Identity:
		return facts{key: l.Key, kind: l.Kind, unit: l.Unit, attributes: l.Attributes}
	case record.Credential:
		return facts{key: l.Key, unit: l.Unit, attributes: l.Attributes}
	case record.Relationship:
		return facts{key: l.Key, unit: l.Unit, rel: l.Rel, attributes: l.Attributes}
	case record.Usage:
		return facts{key: l.Key, unit: l.Unit}
	default:
		t.Fatalf("unexpected data line %T", line)
		return facts{}
	}
}

// admitted fails the test unless the Entra connector declares everything the line uses. Ingestion
// makes these checks before it stores a record.
func admitted(t *testing.T, meta sdk.Metadata, line record.Line) {
	t.Helper()
	f := factsOf(t, line)
	kind, ok := meta.UnitKindOf(f.unit)
	if !ok || !slices.Contains(kind.Produces, line.LineType()) {
		t.Fatalf("unit %s does not declare %s records", f.unit, line.LineType())
	}
	namespace, _, _ := strings.Cut(f.key, ":")
	if !slices.Contains(meta.Namespaces, namespace) {
		t.Fatalf("key %s: namespace %q is not declared", f.key, namespace)
	}
	if f.kind != "" && !slices.Contains(meta.IdentityKinds, f.kind) {
		t.Fatalf("identity kind %q is not declared", f.kind)
	}
	if f.rel != "" && !slices.Contains(kind.Relationships, f.rel) {
		t.Fatalf("unit %s does not declare %s relationships", f.unit, f.rel)
	}
	if err := meta.CheckAttributes(line.LineType(), f.attributes); err != nil {
		t.Fatalf("key %s: %v", f.key, err)
	}
}

func isData(line record.Line) bool {
	return !slices.Contains([]record.Type{
		record.TypeHeader, record.TypeCoverage, record.TypeTrailer, record.TypeWarning,
	}, line.LineType())
}

func TestScanIsAValidEntraStream(t *testing.T) {
	// The second shape has as many owners as an object can take, among the fewest people.
	for _, s := range []shape{
		small, {identities: 10, records: 1000, seed: 2}, {identities: 50, records: 5000, seed: 1},
	} {
		for _, scan := range []int{1, 2} {
			checkStream(t, s, scan)
		}
	}
}

func checkStream(t *testing.T, s shape, scan int) {
	t.Helper()
	meta := entra.New().Metadata()
	lines, got := scanLines(t, s, scan)
	header, ok := lines[0].(record.Header)
	if !ok || header.Connector.ID != meta.ID || header.Source["tenant_id"] != s.tenant() {
		t.Fatalf("scan %d: first line is %+v, want an entra header for the shape's tenant",
			scan, lines[0])
	}
	trailer, ok := lines[len(lines)-1].(record.Trailer)
	if !ok || trailer.Outcome != record.OutcomeComplete || len(trailer.Coverage) != len(units) {
		t.Fatalf("scan %d: last line is %+v, want a complete trailer", scan, lines[len(lines)-1])
	}
	keys := map[string]bool{}
	kinds := map[string]string{}
	people := map[string]record.AccountState{}
	for _, line := range lines {
		if !isData(line) {
			continue
		}
		admitted(t, meta, line)
		id := string(line.LineType()) + " " + factsOf(t, line).key
		if keys[id] {
			t.Fatalf("scan %d repeats %s", scan, id)
		}
		keys[id] = true
		checkInstance(t, line, kinds)
		checkPerson(t, line, people)
	}
	identities := trailer.Records[record.TypeIdentity]
	if len(keys) != got.total || identities != got.records[record.TypeIdentity] {
		t.Fatalf("scan %d: %d data lines, trailer %v; writeScan counted %d", scan, len(keys),
			trailer.Records, got.total)
	}
}

// checkPerson fails the test when two owner records of one scan give one person different
// account states, which would leave the stored state to the order of the records.
func checkPerson(t *testing.T, line record.Line, people map[string]record.AccountState) {
	t.Helper()
	rel, ok := line.(record.Relationship)
	if !ok || rel.To.RefKind != record.RefHuman {
		return
	}
	if state, seen := people[rel.To.Key]; seen && state != rel.To.AccountState {
		t.Fatalf("%s is %s and %s in one scan", rel.To.Key, state, rel.To.AccountState)
	}
	people[rel.To.Key] = rel.To.AccountState
}

// checkInstance fails the test when an instance_of relationship starts at a managed identity, which
// has no application. Principals come before their instances in a scan.
func checkInstance(t *testing.T, line record.Line, kinds map[string]string) {
	t.Helper()
	if identity, ok := line.(record.Identity); ok {
		kinds[identity.Key] = identity.Kind
	}
	rel, ok := line.(record.Relationship)
	if ok && rel.Rel == record.RelInstanceOf && kinds[rel.From.Key] == "entra.managed_identity" {
		t.Fatalf("%s is an instance from a managed identity", rel.Key)
	}
}

func TestFirstScanHasTheShapesCounts(t *testing.T) {
	_, got := scanLines(t, small, 1)
	if got.records[record.TypeIdentity] != small.identities {
		t.Errorf("identities = %d, want %d", got.records[record.TypeIdentity], small.identities)
	}
	if others := got.total - got.records[record.TypeIdentity]; others != small.records {
		t.Errorf("other records = %d, want %d", others, small.records)
	}
}

// dataByKey indexes a scan's data lines by type and key, as JSON.
func dataByKey(t *testing.T, lines []record.Line) map[string]string {
	t.Helper()
	byKey := map[string]string{}
	for _, line := range lines {
		if !isData(line) {
			continue
		}
		var buf bytes.Buffer
		if err := record.NewEncoder(&buf).Encode(line); err != nil {
			t.Fatal(err)
		}
		byKey[string(line.LineType())+" "+factsOf(t, line).key] = buf.String()
	}
	return byKey
}

func TestSameSeedDrawsTheSameRecords(t *testing.T) {
	first, _ := scanLines(t, small, 1)
	again, _ := scanLines(t, small, 1)
	other, _ := scanLines(t, shape{identities: 200, records: 2000, seed: 8}, 1)
	a, b, c := dataByKey(t, first), dataByKey(t, again), dataByKey(t, other)
	for key, line := range a {
		if b[key] != line {
			t.Fatalf("%s differs between two draws of one seed", key)
		}
		if _, shared := c[key]; shared {
			t.Fatalf("%s appears under another seed, whose tenant differs", key)
		}
	}
}

func TestSecondScanChangesAndDropsAFewRecordsPerUnit(t *testing.T) {
	big := shape{identities: 2000, records: 20000, seed: 3}
	firstLines, _ := scanLines(t, big, 1)
	secondLines, _ := scanLines(t, big, 2)
	first, second := dataByKey(t, firstLines), dataByKey(t, secondLines)
	perUnit := map[record.Unit][3]int{}
	for _, line := range firstLines {
		if !isData(line) {
			continue
		}
		f := factsOf(t, line)
		key := string(line.LineType()) + " " + f.key
		counts := perUnit[f.unit]
		switch now, ok := second[key]; {
		case !ok:
			counts[0]++
		case now != first[key]:
			counts[1]++
		}
		counts[2]++
		perUnit[f.unit] = counts
	}
	for unit, c := range perUnit {
		gone, changed, total := float64(c[0]), float64(c[1]), float64(c[2])
		if gone/total < 0.02 || gone/total > 0.08 {
			t.Errorf("%s: %d of %d gone, want about %.0f%%", unit, c[0], c[2], goneShare*100)
		}
		if changed == 0 && total > 100 {
			t.Errorf("%s: nothing changed of %d", unit, c[2])
		}
	}
	if len(second) <= len(first)*90/100 {
		t.Errorf("scan 2 has %d records, scan 1 %d: it should keep most", len(second), len(first))
	}
}

func TestTooSmallAShapeIsRefused(t *testing.T) {
	for _, s := range []shape{
		{identities: 5, records: 100},
		{identities: 100, records: 50},
		{identities: 100, records: 1000, seed: 1 << 32},
	} {
		if _, err := writeScan(&bytes.Buffer{}, s, 1, day); err == nil {
			t.Errorf("shape %+v was accepted", s)
		}
	}
}
