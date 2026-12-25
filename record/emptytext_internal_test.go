package record

import (
	"strings"
	"testing"
)

// A schema the rule reader cannot follow is an error, not a hang or a crash.
func TestEmptyRuleReaderRefusesBrokenReferences(t *testing.T) {
	for name, tt := range map[string]struct {
		defs    map[string]any
		wantErr string
	}{
		"definition that refers to itself": {
			defs: map[string]any{"node": map[string]any{
				"properties": map[string]any{"next": map[string]any{"$ref": "#/$defs/node"}},
			}},
			wantErr: `definition "node" refers to itself`,
		},
		"reference to a missing definition": {
			defs: map[string]any{"node": map[string]any{
				"items": map[string]any{"$ref": "#/$defs/gone"},
			}},
			wantErr: `no definition "gone"`,
		},
	} {
		reader := emptyRuleReader{defs: tt.defs, done: map[string]*emptyRule{}}
		_, err := reader.ref("node")
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", name, err, tt.wantErr)
		}
	}
}
