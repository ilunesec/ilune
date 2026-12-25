package ingest_test

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// Counts that overflow must not wrap around and match the trailer.
func TestWarningCountsThatOverflowAreRefused(t *testing.T) {
	h := &harness{t: t, clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)}
	huge := record.Warning{
		Type: record.TypeWarning, Code: "slow", Message: "slow", Count: math.MaxInt,
	}
	small := record.Warning{Type: record.TypeWarning, Code: "slow", Message: "slow", Count: 4}
	file := h.file(scan{
		records: apps(1), coverage: complete(), warningLines: []record.Warning{huge, huge, small},
	})
	_, err := ingest.VerifyStream(bytes.NewReader(file), testMetadata())
	if err == nil || !strings.Contains(err.Error(), "more warnings than an upload can hold") {
		t.Fatalf("error = %v, want warning counts that overflow refused", err)
	}
}

func TestWarningCountsUpToTheLimitAreAccepted(t *testing.T) {
	h := &harness{t: t, clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)}
	most := record.Warning{
		Type: record.TypeWarning, Code: "slow", Message: "slow", Count: math.MaxInt - 1,
	}
	one := record.Warning{Type: record.TypeWarning, Code: "slow", Message: "slow", Count: 1}
	file := h.file(scan{
		records: apps(1), coverage: complete(), warningLines: []record.Warning{most, one},
	})
	verified, err := ingest.VerifyStream(bytes.NewReader(file), testMetadata())
	if err != nil {
		t.Fatalf("VerifyStream: %v", err)
	}
	if verified.Warnings != math.MaxInt {
		t.Errorf("warnings = %d, want %d", verified.Warnings, math.MaxInt)
	}
}
