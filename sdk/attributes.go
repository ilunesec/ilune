package sdk

import (
	"fmt"

	"github.com/ilunesec/ilune/record"
)

// CheckAttributes refuses an attribute that the connector did not declare for
// the record type, or whose value has the wrong type. It accepts values of the
// Go types that a connector builds, such as []string and record.Ref. It also
// accepts their decoded JSON forms, such as []any. So a live scan and an
// uploaded file follow the same rule.
func (m Metadata) CheckAttributes(recordType record.Type, attributes map[string]any) error {
	declared := m.Attributes[recordType]
	for name, value := range attributes {
		attrType, ok := declared[name]
		if !ok {
			return fmt.Errorf("attribute %q is not declared by the connector", name)
		}
		if !attributeMatches(attrType, value) {
			return fmt.Errorf("attribute %q is a %T, want %s", name, value, attrType)
		}
	}
	return nil
}

var attributeChecks = map[AttrType]func(any) bool{
	AttrString:  isA[string],
	AttrBool:    isA[bool],
	AttrNumber:  isNumber,
	AttrStrings: isStrings,
	AttrRef:     isRef,
}

func attributeMatches(attrType AttrType, value any) bool {
	check, ok := attributeChecks[attrType]
	return ok && check(value)
}

func isNumber(value any) bool {
	return isA[int](value) || isA[int64](value) || isA[float64](value)
}

func isA[T any](value any) bool {
	_, ok := value.(T)
	return ok
}

func isStrings(value any) bool {
	switch typed := value.(type) {
	case []string:
		return true
	case []any:
		for _, item := range typed {
			if !isA[string](item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// isRef accepts a record.Ref or its JSON form. Both the key and the kind must
// be set.
func isRef(value any) bool {
	switch typed := value.(type) {
	case record.Ref:
		return typed.Key != "" && typed.RefKind != ""
	case map[string]any:
		key, _ := typed["key"].(string)
		kind, _ := typed["ref_kind"].(string)
		return key != "" && kind != ""
	default:
		return false
	}
}
