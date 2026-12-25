package server

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/apiserver"
)

// read is a source whose latest scan finished in state, at finishedAt when
// given, and read every area.
func read(state string, finishedAt *time.Time) apiserver.ReportCoverage {
	coverage := apiserver.ReportCoverage{
		SourceId: uuid.New(), Source: "tenant-one", AreasKnown: true,
		AreasNotRead: []string{}, HeldUnits: []string{},
	}
	coverage.LatestRun = &struct {
		FinishedAt *time.Time `json:"finished_at,omitempty"`
		Id         uuid.UUID  `json:"id"`
		State      string     `json:"state"`
	}{FinishedAt: finishedAt, Id: uuid.New(), State: state}
	return coverage
}

// A latest scan that failed, or has not finished, says nothing of what it
// read, so the source is not complete even when every area was read before.
func TestCoverageOfAnUnfinishedOrFailedScan(t *testing.T) {
	at := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	checks := []struct {
		state    string
		finished *time.Time
		complete bool
	}{
		{"complete", &at, true},
		{"complete_with_warnings", &at, true},
		{"partial", &at, true},
		{"failed", &at, false},
		{"cancelled", &at, false},
		{"running", nil, false},
		{"complete", nil, false},
	}
	for _, check := range checks {
		if got := isComplete(read(check.state, check.finished)); got != check.complete {
			t.Errorf("%s (finished %v): complete = %v, want %v", check.state,
				check.finished != nil, got, check.complete)
		}
	}
}

// The download's header says complete only when there are sources and every
// one is complete.
func TestCoverageHeader(t *testing.T) {
	at := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	done, failed := read("complete", &at), read("failed", &at)
	done.Complete = true
	checks := []struct {
		name     string
		coverage []apiserver.ReportCoverage
		want     string
	}{
		{"no sources", nil, "incomplete"},
		{"every source complete", []apiserver.ReportCoverage{done, done}, "complete"},
		{"one not complete", []apiserver.ReportCoverage{done, failed}, "incomplete"},
	}
	for _, check := range checks {
		if got := coverageHeader(check.coverage); got != check.want {
			t.Errorf("%s: header = %q, want %q", check.name, got, check.want)
		}
	}
}
