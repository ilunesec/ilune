package reports_test

import (
	"bytes"
	"encoding/csv"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/internal/reports"
)

// Only cells that start like a formula get a quote.
func TestCSVNeutralisesFormulaCells(t *testing.T) {
	cells := []string{
		"=HYPERLINK(\"x\")", "+1", "-2", "@SUM(A1)", "\tcmd", "\rcmd", "plain", "a=b", "", "1-2",
	}
	want := []string{
		"'=HYPERLINK(\"x\")", "'+1", "'-2", "'@SUM(A1)", "'\tcmd", "'\rcmd", "plain", "a=b", "",
		"1-2",
	}
	var out bytes.Buffer
	err := reports.WriteCSV(&out, reports.Table{
		Name: "test", Columns: []string{"=title"}, Rows: [][]string{cells},
	})
	if err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	reader := csv.NewReader(&out)
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("read the CSV back: %v", err)
	}
	if rows[0][0] != "'=title" {
		t.Errorf("header = %q, want it neutralised", rows[0][0])
	}
	if !slices.Equal(rows[1], want) {
		t.Errorf("row = %q\nwant %q", rows[1], want)
	}
}
