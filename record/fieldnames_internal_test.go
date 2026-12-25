package record

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// jsonFields must name fields as encoding/json does. Otherwise Decode could
// refuse a field that Encode writes.
func TestJSONFieldsFollowEncodingJSON(t *testing.T) {
	type inner struct {
		Shared string `json:"shared"`
		Deep   string `json:"deep"`
	}
	type pointed struct {
		Far string `json:"far"`
	}
	type outer struct {
		inner
		*pointed
		Shared   int `json:"shared"`
		Untagged string
		Skipped  string `json:"-"`
		Options  string `json:",omitempty"`
		hidden   string
	}
	_ = outer{}.hidden
	fields := jsonFields(reflect.TypeFor[outer]())
	names := slices.Sorted(maps.Keys(fields))
	want := []string{"Options", "Untagged", "deep", "far", "shared"}
	if !slices.Equal(names, want) {
		t.Errorf("fields = %v, want %v", names, want)
	}
	if fields["shared"] != reflect.TypeFor[int]() {
		t.Errorf("shared is %v, want the outer struct's int", fields["shared"])
	}
}

// No record type nests structs this deep yet, so Decode cannot reach these
// cases.
func TestFieldNamesAreCheckedAtEveryDepth(t *testing.T) {
	type leaf struct {
		Name string `json:"name"`
	}
	type branch struct {
		Leaf   leaf            `json:"leaf"`
		Leaves []leaf          `json:"leaves"`
		ByName map[string]leaf `json:"by_name"`
	}
	type root struct {
		Branch branch `json:"branch"`
	}
	bad := map[string]any{"NAME": "x"}
	tests := map[string]map[string]any{
		"struct in a struct": {"leaf": bad},
		"struct in a list":   {"leaves": []any{map[string]any{"name": "ok"}, bad}},
		"struct in a map":    {"by_name": map[string]any{"a": bad}},
	}
	for label, value := range tests {
		t.Run(label, func(t *testing.T) {
			err := checkFieldNames(reflect.TypeFor[root](), map[string]any{"branch": value})
			if err == nil || !strings.Contains(err.Error(), `unknown field "NAME"`) {
				t.Errorf("error = %v, want the nested NAME refused", err)
			}
		})
	}
	good := map[string]any{"branch": map[string]any{
		"leaf":    map[string]any{"name": "a"},
		"by_name": map[string]any{"Any Key": map[string]any{"name": "b"}},
	}}
	if err := checkFieldNames(reflect.TypeFor[root](), good); err != nil {
		t.Errorf("exact names at every depth: %v", err)
	}
}
