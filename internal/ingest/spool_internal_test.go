package ingest

import (
	"strings"
	"testing"
)

// The spool limit protects the disk when there is no request limit, as with
// ilune-server import.
func TestSpoolRefusesRecordsPastItsLimit(t *testing.T) {
	spooled, err := newSpool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := spooled.remove(); err != nil {
			t.Error(err)
		}
	})
	if spooled.limit != maxSpoolBytes {
		t.Errorf("limit = %d, want %d", spooled.limit, maxSpoolBytes)
	}
	spooled.limit = 10
	if err := spooled.add([]byte("123456789")); err != nil {
		t.Fatalf("a line that fits: %v", err)
	}
	err = spooled.add([]byte("x"))
	if err == nil || !strings.Contains(err.Error(), "pass 10 bytes") {
		t.Errorf("a line past the limit: error = %v", err)
	}
}
