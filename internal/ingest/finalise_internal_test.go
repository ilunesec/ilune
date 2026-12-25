package ingest

import "testing"

func TestStatisticsStale(t *testing.T) {
	tests := []struct {
		name    string
		changed int
		first   bool
		rows    int64
		known   bool
		want    bool
	}{
		{"never gathered", 1, false, 0, false, true},
		{"gathered on an empty table", 1, false, 0, true, true},
		{"just under a tenth", 99, false, 1_000, true, false},
		{"a tenth", 100, false, 1_000, true, true},
		{"a small run on a large inventory", 9_999, false, 10_000_000, true, false},
		{"the cap on a large inventory", 10_000, false, 10_000_000, true, true},
		{"a unit's first records in a large inventory", 1, true, 10_000_000, true, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := statisticsStale(test.changed, test.first, test.rows, test.known)
			if got != test.want {
				t.Errorf("statisticsStale(%d, %v, %d, %v) = %v, want %v",
					test.changed, test.first, test.rows, test.known, got, test.want)
			}
		})
	}
}
