package sdk_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

func attributeMetadata() sdk.Metadata {
	return sdk.Metadata{Attributes: map[record.Type]map[string]sdk.AttrType{
		record.TypeIdentity: {
			"tier": sdk.AttrString, "enabled": sdk.AttrBool, "age": sdk.AttrNumber,
			"tags": sdk.AttrStrings, "owner": sdk.AttrRef,
		},
	}}
}

// asDecoded returns attributes as JSON decodes them from an uploaded stream.
func asDecoded(t *testing.T, attributes map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(attributes)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return decoded
}

func TestCheckAttributesAcceptsBuiltAndDecodedValues(t *testing.T) {
	built := map[string]any{
		"tier": "gold", "enabled": true, "age": 3, "tags": []string{"a", "b"},
		"owner": record.Ref{Key: "entra-object:1", RefKind: record.RefHuman},
	}
	for name, attributes := range map[string]map[string]any{
		"built": built, "decoded": asDecoded(t, built),
	} {
		if err := attributeMetadata().CheckAttributes(record.TypeIdentity, attributes); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckAttributesRefuses(t *testing.T) {
	tests := map[string]struct {
		attributes map[string]any
		want       string
	}{
		"undeclared":                 {map[string]any{"colour": "red"}, `"colour" is not declared`},
		"number as text":             {map[string]any{"age": "3"}, `"age" is a string, want number`},
		"text in a number":           {map[string]any{"tier": 3.0}, `"tier" is a float64`},
		"list with a number":         {map[string]any{"tags": []any{"a", 1.0}}, `"tags"`},
		"ref without kind":           {map[string]any{"owner": map[string]any{"key": "x:1"}}, `"owner"`},
		"ref as text":                {map[string]any{"owner": "x:1"}, `"owner" is a string`},
		"bool as text":               {map[string]any{"enabled": "true"}, `"enabled"`},
		"empty ref":                  {map[string]any{"owner": record.Ref{}}, `"owner"`},
		"undeclared for credentials": {map[string]any{"tier": "gold"}, `"tier" is not declared`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			recordType := record.TypeIdentity
			if name == "undeclared for credentials" {
				recordType = record.TypeCredential
			}
			err := attributeMetadata().CheckAttributes(recordType, tt.attributes)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %s", err, tt.want)
			}
		})
	}
}
