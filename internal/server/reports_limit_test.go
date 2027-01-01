package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// reportAnswer is the part of a report's answer that a limit changes.
type reportAnswer struct {
	Columns []string
	Rows    [][]string
	RowRefs []map[string]any `json:"row_refs"`
	// Sections and RowSources are nil if the answer leaves them out.
	Sections   []reportTable
	RowSources []reportSource `json:"row_sources"`
}

type reportTable struct {
	Name  string
	Total int
}

type reportSource struct {
	SourceID string `json:"source_id"`
	Source   string
}

func (f *inventoryFixture) answer(path string) reportAnswer {
	f.t.Helper()
	var answer reportAnswer
	raw := f.expect(http.StatusOK, http.MethodGet, "/api/v1/reports/"+path, aliceToken, nil).raw
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		f.t.Fatalf("%s: %v", path, err)
	}
	return answer
}

// The tables of each report, and the column and value that put a row in one.
var reportTables = map[string]struct{ other, column, value string }{
	"credential_expiry":    {},
	"stale_and_orphaned":   {"usage_not_measured", "issue", "usage_not_measured"},
	"privileged":           {"earlier_read", "earlier_read", "true"},
	"changes_and_coverage": {"coverage", "section", "coverage"},
}

// limited is what an answer with a limit must hold, taken from the full answer:
// the first rows of each table in their order, and every table's total.
func limited(name string, full reportAnswer, limit int) reportAnswer {
	table := reportTables[name]
	tables := []reportTable{{Name: "main"}}
	if table.other != "" {
		tables = append(tables, reportTable{Name: table.other})
	}
	want := reportAnswer{Columns: full.Columns, Rows: [][]string{}, RowRefs: []map[string]any{}}
	for i, row := range full.Rows {
		in := 0
		if table.other != "" && row[slices.Index(full.Columns, table.column)] == table.value {
			in = 1
		}
		if tables[in].Total < limit {
			want.Rows = append(want.Rows, row)
			want.RowRefs = append(want.RowRefs, full.RowRefs[i])
		}
		tables[in].Total++
	}
	want.Sections = tables
	return want
}

// everyTable fills each table of each report with at least two rows.
func everyTable(f *inventoryFixture) {
	f.t.Helper()
	estate := []record.Line{
		app(1, "One"), app(2, "Two"), app(3, "Three"), app(4, "Four"),
		grant(1, true), grant(2, true), grant(3, true), grant(4, true),
		entry(1, "old", "2026-09-01T00:00:00Z"), entry(2, "older", "2026-08-01T00:00:00Z"),
	}
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	estate[0], estate[1] = app(1, "Uno"), app(2, "Dos")
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	// Without two of the grants, a partial scan leaves them from an earlier read.
	f.upload(f.stream(slices.Concat(estate[:6], estate[8:]), record.StatusPartial, "tenant-1"),
		http.StatusCreated)
	f.useSecondSource()
	f.upload(f.stream([]record.Line{app(9, "Nine")}, record.StatusPartial, "tenant-2"),
		http.StatusCreated)
}

// With a limit, a report holds the first rows of each of its tables, every
// table's total and the sources of all rows. Without one, it is unchanged.
func TestReportLimit(t *testing.T) {
	f := newInventoryFixture(t)
	everyTable(f)
	for name := range reportTables {
		path := name + "?since=2026-09-01T00:00:00Z"
		body := f.get("/api/v1/reports/" + path).body
		for _, field := range []string{"sections", "row_sources"} {
			if _, ok := body[field]; ok {
				t.Errorf("%s without a limit has %s", name, field)
			}
		}
		full := f.answer(path)
		for _, table := range limited(name, full, 0).Sections {
			if table.Total < 2 {
				t.Fatalf("%s: the %s table holds %d rows, want 2 or more", name, table.Name,
					table.Total)
			}
		}
		for _, limit := range []int{0, 1, 2, 1000} {
			got := f.answer(fmt.Sprintf("%s&limit=%d", path, limit))
			want := limited(name, full, limit)
			if fmt.Sprint(got.Rows) != fmt.Sprint(want.Rows) ||
				fmt.Sprint(got.RowRefs) != fmt.Sprint(want.RowRefs) {
				t.Errorf("%s limit %d: rows = %v %v, want %v %v", name, limit, got.Rows,
					got.RowRefs, want.Rows, want.RowRefs)
			}
			if !slices.Equal(got.Sections, want.Sections) {
				t.Errorf("%s limit %d: sections = %v, want %v", name, limit, got.Sections,
					want.Sections)
			}
		}
	}
}

// names lists the sources of an answer's rows.
func (a reportAnswer) names() []string {
	var names []string
	for _, source := range a.RowSources {
		names = append(names, source.Source)
	}
	return names
}

// The sources of a limited report are those of all its rows, also of rows that
// the limit leaves out. A source that only recorded a grant comes last, also
// after a source whose rows come later.
func TestReportLimitSources(t *testing.T) {
	f := newInventoryFixture(t)
	first := f.source
	f.upload(f.stream([]record.Line{app(1, "Vendor")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.useSecondSource()
	grants := f.source
	f.upload(f.stream([]record.Line{grant(1, true)}, record.StatusComplete, "tenant-2"),
		http.StatusCreated)
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-zulu", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-3"},
		})
	f.source, _ = created.body["id"].(string)
	later := f.source
	f.upload(f.stream([]record.Line{app(2, "Own"), grant(2, true)}, record.StatusComplete,
		"tenant-3"), http.StatusCreated)
	rows := []reportSource{{first, "tenant-one"}, {later, "tenant-zulu"}}
	for name, want := range map[string][]reportSource{
		"stale_and_orphaned": rows,
		"privileged":         append(slices.Clone(rows), reportSource{grants, "tenant-two"}),
	} {
		if got := f.answer(name + "?limit=0").RowSources; !slices.Equal(got, want) {
			t.Errorf("%s: row_sources = %v, want %v", name, got, want)
		}
	}
	empty := f.get("/api/v1/reports/credential_expiry?limit=5").body
	if fmt.Sprint(empty["row_sources"]) != "[]" || fmt.Sprint(empty["rows"]) != "[]" {
		t.Errorf("a report without rows = %v, want empty lists", empty)
	}
}

// A deleted source and another workspace add nothing to a total or a source.
func TestReportLimitCountsOnlyWhatIsShown(t *testing.T) {
	f, other := newInventoryFixture(t), newInventoryFixture(t)
	everyTable(other)
	f.upload(f.stream([]record.Line{app(1, "Mine")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	first := f.source
	f.useSecondSource()
	f.upload(f.stream([]record.Line{app(2, "Gone")}, record.StatusComplete, "tenant-2"),
		http.StatusCreated)
	if got := f.answer("stale_and_orphaned?limit=1").names(); len(got) != 2 {
		t.Fatalf("sources before the deletion = %v, want two", got)
	}
	f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/sources/"+f.source, aliceToken, nil)
	got := f.answer("stale_and_orphaned?limit=1")
	want := []reportTable{{"main", 1}, {"usage_not_measured", 1}}
	if !slices.Equal(got.Sections, want) ||
		!slices.Equal(got.RowSources, []reportSource{{first, "tenant-one"}}) {
		t.Errorf("after the deletion = %v %v, want %v from tenant-one", got.Sections,
			got.RowSources, want)
	}
}

// A limit that is not a whole number of zero or more is refused. The CSV has
// every row, whatever limit is asked of it.
func TestReportLimitInvalidAndDownload(t *testing.T) {
	f := newInventoryFixture(t)
	everyTable(f)
	for _, bad := range []string{"-1", "ten", "1.5", ""} {
		f.expect(http.StatusBadRequest, http.MethodGet,
			"/api/v1/reports/privileged?limit="+bad, aliceToken, nil)
	}
	for name := range reportTables {
		path := name + "/download?since=2026-09-01T00:00:00Z"
		whole := f.expect(http.StatusOK, http.MethodGet, "/api/v1/reports/"+path, aliceToken,
			nil).raw
		asked := f.expect(http.StatusOK, http.MethodGet, "/api/v1/reports/"+path+"&limit=1",
			aliceToken, nil).raw
		rows := len(f.answer(name + "?since=2026-09-01T00:00:00Z").Rows)
		if got := strings.Count(asked, "\n") - 1; got != rows || asked != whole {
			t.Errorf("%s: the CSV has %d rows, want %d", name, got, rows)
		}
	}
}
