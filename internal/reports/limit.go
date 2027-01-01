package reports

import (
	"slices"

	"github.com/google/uuid"
)

// The tables a report's rows are shown in. Every report has the main table.
const (
	MainTable             = "main"
	UsageNotMeasuredTable = "usage_not_measured"
	EarlierReadTable      = "earlier_read"
	CoverageTable         = "coverage"
)

// otherTables lists the tables a report has beside the main one.
var otherTables = map[string][]string{
	StaleAndOrphaned:   {UsageNotMeasuredTable},
	Privileged:         {EarlierReadTable},
	ChangesAndCoverage: {CoverageTable},
}

// Section is one of a report's tables and the number of its rows.
type Section struct {
	Name  string
	Total int
}

// Source is a source that a report's rows name.
type Source struct {
	ID   uuid.UUID
	Name string
}

// rowInfo says which table a row is in and which sources it names. Only a
// privileged grant has a grant source.
type rowInfo struct {
	table         string
	source, grant Source
}

// Limit cuts a report to the first n rows of each of its tables, in their order.
// It also returns every table, with the number of all its rows, and the sources
// of all rows. The report itself is not changed.
func Limit(report Table, n int) (Table, []Section, []Source) {
	var sections []Section
	index := map[string]int{}
	for _, name := range append([]string{MainTable}, otherTables[report.Name]...) {
		index[name] = len(sections)
		sections = append(sections, Section{Name: name})
	}
	cut := report
	cut.Rows, cut.Refs, cut.info = [][]string{}, []RowRef{}, nil
	for i, row := range report.Rows {
		section := &sections[index[report.info[i].table]]
		if section.Total < n {
			cut.Rows = append(cut.Rows, row)
			cut.Refs = append(cut.Refs, report.Refs[i])
			cut.info = append(cut.info, report.info[i])
		}
		section.Total++
	}
	return cut, sections, sourcesOf(report.info, sections)
}

// sourcesOf lists each source once, in the order a reader of the tables meets
// them. Sources that only recorded a grant come last.
func sourcesOf(rows []rowInfo, sections []Section) []Source {
	rank := map[string]int{}
	for i, section := range sections {
		rank[section.Name] = i
	}
	byTable := slices.SortedStableFunc(slices.Values(rows), func(a, b rowInfo) int {
		return rank[a.table] - rank[b.table]
	})
	sources := []Source{}
	seen := map[uuid.UUID]bool{}
	add := func(source Source) {
		if source.Name != "" && !seen[source.ID] {
			seen[source.ID] = true
			sources = append(sources, source)
		}
	}
	for _, row := range byTable {
		add(row.source)
	}
	for _, row := range byTable {
		add(row.grant)
	}
	return sources
}
