package ingest

import (
	"encoding/json"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// Decode accepts an offset of 24 hours, which cannot be written back as JSON.
// Left as it is, it would stop an upload after earlier batches were stored.
func TestEveryDecodedDateCanBeStored(t *testing.T) {
	line, err := record.Decode([]byte(`{"type":"secret_entry","key":"fake:1",` +
		`"unit":"secrets/sub-1","kind":"fake.secret","class":"secret",` +
		`"store":{"key":"fake:store","ref_kind":"resource"},"display_name":"a",` +
		`"state":"active","expiry":"unknown",` +
		`"created_at":"2020-01-02T00:00:00+24:00","updated_at":"2020-01-02T00:00:00+24:00"}`))
	if err != nil {
		t.Fatal(err)
	}
	usable, unusable := usableDates(line)
	got, err := json.Marshal(usable)
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		CreatedAt string `json:"created_at"`
		UpdatedAt string `json:"updated_at"`
	}
	if err := json.Unmarshal(got, &stored); err != nil {
		t.Fatal(err)
	}
	want := "2020-01-01T00:00:00Z"
	if unusable != 0 || stored.CreatedAt != want || stored.UpdatedAt != want {
		t.Errorf("stored %s with %d unusable", got, unusable)
	}
}
