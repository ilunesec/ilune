package record

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"sync"
)

//go:embed schema/v0.json
var jsonSchema []byte

// JSONSchema returns the published JSON Schema for one stream line.
func JSONSchema() []byte {
	return bytes.Clone(jsonSchema)
}

// Encoder writes stream lines as newline-delimited JSON.
type Encoder struct {
	w io.Writer
}

// NewEncoder returns an Encoder that writes to w.
func NewEncoder(w io.Writer) *Encoder {
	return &Encoder{w: w}
}

// Encode validates a line and writes it, followed by a newline. An invalid
// line is not written.
func (e *Encoder) Encode(line Line) error {
	if err := line.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(line)
	if err != nil {
		return fmt.Errorf("encode %s line: %w", line.LineType(), err)
	}
	if _, err := e.w.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write %s line: %w", line.LineType(), err)
	}
	return nil
}

var decoders = map[Type]func([]byte) (Line, error){
	TypeHeader:       decodeAs[Header],
	TypeIdentity:     decodeAs[Identity],
	TypeCredential:   decodeAs[Credential],
	TypeSecretEntry:  decodeAs[SecretEntry],
	TypeRelationship: decodeAs[Relationship],
	TypeUsage:        decodeAs[Usage],
	TypeCoverage:     decodeAs[Coverage],
	TypeWarning:      decodeAs[Warning],
	TypeTrailer:      decodeAs[Trailer],
}

// Decode parses one stream line and validates it. Unknown line types and
// unknown fields are errors.
func Decode(data []byte) (Line, error) {
	var probe struct {
		Type Type `json:"type"`
	}
	// This check must come first. json.Unmarshal reads the whole line, so it
	// refuses anything after the first JSON value, which the decoders below
	// would not.
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("decode stream line: %w", err)
	}
	decode, ok := decoders[probe.Type]
	if !ok {
		return nil, fmt.Errorf("decode stream line: unknown type %q", quotable(probe.Type))
	}
	line, err := decode(data)
	if err != nil {
		// json's error quotes the whole name of an unknown field. The line
		// chose that name, so it can be very long.
		return nil, fmt.Errorf("decode %s line: %s", probe.Type, boundTo(err.Error(), maxErrorLength))
	}
	if err := checkPresent(line, data); err != nil {
		return nil, err
	}
	if err := line.Validate(); err != nil {
		return nil, err
	}
	if err := checkEmpty(probe.Type, data); err != nil {
		return nil, err
	}
	return line, nil
}

func decodeAs[T Line](data []byte) (Line, error) {
	var line T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&line); err != nil {
		return nil, err
	}
	return line, nil
}

// schemaRequired lists, for each line type, the top-level fields that the
// published schema requires. It is read from the schema itself, so the two
// always agree.
var schemaRequired = sync.OnceValues(func() (map[Type][]string, error) {
	var schema struct {
		Defs map[string]struct {
			Required []string `json:"required"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(jsonSchema, &schema); err != nil {
		return nil, fmt.Errorf("read the JSON Schema: %w", err)
	}
	required := map[Type][]string{}
	for name, definition := range schema.Defs {
		required[Type(name)] = definition.Required
	}
	return required, nil
})

// schemaNullable lists, for each line type, the top-level fields that may be
// null. It is read from the schema, so that Decode follows the published rule.
var schemaNullable = sync.OnceValues(func() (map[Type]map[string]bool, error) {
	var schema struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Type json.RawMessage `json:"type"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(jsonSchema, &schema); err != nil {
		return nil, fmt.Errorf("read the JSON Schema: %w", err)
	}
	nullable := map[Type]map[string]bool{}
	for name, definition := range schema.Defs {
		fields := map[string]bool{}
		for field, property := range definition.Properties {
			var types []string
			if json.Unmarshal(property.Type, &types) == nil && slices.Contains(types, "null") {
				fields[field] = true
			}
		}
		nullable[Type(name)] = fields
	}
	return nullable, nil
})

// checkNulls refuses a null that the schema does not allow, such as "key_info":
// null or a null inside an object. Go would read it as a zero value. It also
// refuses a field name that differs from the schema's only in case. Fields are
// checked in order, so the same line always gets the same error.
func checkNulls(lineType Type, lineStruct reflect.Type, fields map[string]json.RawMessage) error {
	nullable, err := schemaNullable()
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		raw := fields[name]
		field, err := checkFieldName(lineStruct, name)
		if err != nil {
			return fmt.Errorf("decode %s line: %w", lineType, err)
		}
		if string(raw) == "null" {
			if nullable[lineType][name] {
				continue
			}
			return fmt.Errorf("invalid %s line: %s is null", lineType, name)
		}
		if err := checkValue(lineType, name, field, raw); err != nil {
			return err
		}
	}
	return nil
}

// checkValue looks inside a field's value. It refuses a null, and a name that
// differs from the schema's only in case.
func checkValue(lineType Type, name string, field reflect.Type, raw json.RawMessage) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return fmt.Errorf("decode %s line: %w", lineType, err)
	}
	if holdsNull(value) {
		return fmt.Errorf("invalid %s line: %s holds a null", lineType, name)
	}
	if err := checkFieldNames(field, value); err != nil {
		return fmt.Errorf("decode %s line: %s: %w", lineType, name, err)
	}
	return nil
}

func holdsNull(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case []any:
		return slices.ContainsFunc(typed, holdsNull)
	case map[string]any:
		for _, item := range typed {
			if holdsNull(item) {
				return true
			}
		}
	}
	return false
}

// checkPresent refuses a line where a required field is missing, or where any
// field is null and the schema does not allow it. Go's decoder cannot tell
// these from a zero value.
func checkPresent(line Line, data []byte) error {
	lineType := line.LineType()
	required, err := schemaRequired()
	if err != nil {
		return err
	}
	nullable, err := schemaNullable()
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("decode %s line: %w", lineType, err)
	}
	for _, name := range required[lineType] {
		value, ok := fields[name]
		if !ok || string(value) == "null" && !nullable[lineType][name] {
			return fmt.Errorf("invalid %s line: %s is required", lineType, name)
		}
	}
	return checkNulls(lineType, reflect.TypeOf(line), fields)
}
