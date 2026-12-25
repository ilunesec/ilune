package record_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// maxDecodeError is the longest error that Decode may return. Scan files are
// not trusted, and errors about them reach logs and the scanner that uploaded
// them.
const maxDecodeError = 4096

// FuzzDecode feeds Decode arbitrary lines. Whatever a line holds, Decode must
// not panic, and its error must stay short. A line that it accepts must also:
//
//   - pass the published JSON Schema
//   - encode again and read back as the same line
//   - stay valid after Bounded
func FuzzDecode(f *testing.F) {
	for _, line := range validLines() {
		data, err := json.Marshal(line)
		if err != nil {
			f.Fatalf("encode a seed: %v", err)
		}
		f.Add(data)
	}
	for _, line := range []string{
		``, `{}`, `null`, `{"type":`, `{"type":"finding"}`, `{"type":"warning","count":"two"}`,
		`{"type":"warning","code":"c","message":"m","count":1} {"type":"warning"}`,
		`{"type":"identity","key":null}`,
		string(mutate(f, record.TypeIdentity, set("attributes", map[string]any{"owner": map[string]any{
			"key": "entra-object:1", "ref_kind": "human", "account_state": "disabled",
		}}))),
	} {
		f.Add([]byte(line))
	}
	schema := compileSchema(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		line, err := record.Decode(data)
		if err != nil {
			if len(err.Error()) > maxDecodeError {
				t.Fatalf("Decode returned a %d-byte error, more than %d", len(err.Error()),
					maxDecodeError)
			}
			return
		}
		if !schemaAccepts(t, schema, data) {
			t.Fatalf("Decode accepted a line the JSON Schema refuses: %q", data)
		}
		checkRoundTrip(t, line)
		bounded := record.Bounded(line)
		if err := bounded.Validate(); err != nil {
			t.Fatalf("Bounded made a valid line invalid: %v", err)
		}
		if again := record.Bounded(bounded); !reflect.DeepEqual(again, bounded) {
			t.Fatalf("Bounded changed a line it had already bounded")
		}
	})
}

// checkRoundTrip encodes a decoded line and reads it back. From then on it must
// read and write the same. The first encoding may drop fields that were empty,
// such as "attributes": {}, because of omitempty.
func checkRoundTrip(t *testing.T, line record.Line) {
	t.Helper()
	first := encode(t, line)
	again := decode(t, first)
	second := encode(t, again)
	if !bytes.Equal(first, second) {
		t.Fatalf("encoding is not stable:\n%s%s", first, second)
	}
	if third := decode(t, second); !reflect.DeepEqual(third, again) {
		t.Fatalf("round trip changed the line\n got: %#v\nwant: %#v", third, again)
	}
}

func encode(t *testing.T, line record.Line) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := record.NewEncoder(&out).Encode(line); err != nil {
		t.Fatalf("Encode refused a line Decode accepted: %v", err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

func decode(t *testing.T, data []byte) record.Line {
	t.Helper()
	line, err := record.Decode(data)
	if err != nil {
		t.Fatalf("Decode refused a line Encode wrote: %v\n%s", err, data)
	}
	return line
}
