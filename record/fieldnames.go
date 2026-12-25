package record

import (
	"cmp"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

var timeType = reflect.TypeFor[time.Time]()

// checkFieldName refuses a field name that is not exactly one of the struct's
// names. encoding/json ignores case, so it would read "Key" as "key", but the
// published schema refuses "Key". Ilune and other readers of the schema could
// then understand a line differently.
func checkFieldName(structType reflect.Type, name string) (reflect.Type, error) {
	field, ok := jsonFields(structType)[name]
	if !ok {
		return nil, fmt.Errorf("unknown field %q", quotable(name))
	}
	return field, nil
}

// checkFieldNames checks every object key in a decoded value against the Go
// type it was decoded into. A key must match a field name exactly. Maps and
// attributes accept any key.
func checkFieldNames(goType reflect.Type, value any) error {
	for goType.Kind() == reflect.Pointer {
		goType = goType.Elem()
	}
	switch typed := value.(type) {
	case map[string]any:
		return checkObjectNames(goType, typed)
	case []any:
		if goType.Kind() != reflect.Slice && goType.Kind() != reflect.Array {
			return nil
		}
		for _, item := range typed {
			if err := checkFieldNames(goType.Elem(), item); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkObjectNames checks keys in order, so the same line always gets the same
// error. A map accepts any key, but a struct only its own fields.
func checkObjectNames(goType reflect.Type, object map[string]any) error {
	for _, name := range slices.Sorted(maps.Keys(object)) {
		var field reflect.Type
		switch {
		case goType.Kind() == reflect.Map:
			field = goType.Elem()
		case goType.Kind() == reflect.Struct && goType != timeType:
			var err error
			if field, err = checkFieldName(goType, name); err != nil {
				return err
			}
		default:
			return nil
		}
		if err := checkFieldNames(field, object[name]); err != nil {
			return err
		}
	}
	return nil
}

// fieldCache stores the result of jsonFields for each struct type, because
// every line needs it.
var (
	fieldCacheLock sync.Mutex
	fieldCache     = map[reflect.Type]map[string]reflect.Type{}
)

// jsonFields maps each JSON field name of a struct to its type, naming fields
// as encoding/json does. The name comes from the tag, or else is the Go name.
// Fields of an embedded struct without a tag count as the outer struct's own,
// unless the outer struct has a field with that name.
func jsonFields(structType reflect.Type) map[string]reflect.Type {
	fieldCacheLock.Lock()
	cached, ok := fieldCache[structType]
	fieldCacheLock.Unlock()
	if ok {
		return cached
	}
	fields := readFields(structType)
	fieldCacheLock.Lock()
	fieldCache[structType] = fields
	fieldCacheLock.Unlock()
	return fields
}

func readFields(structType reflect.Type) map[string]reflect.Type {
	fields, embedded := map[string]reflect.Type{}, map[string]reflect.Type{}
	for field := range structType.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		switch inner, isStruct := embeddedStruct(field); {
		case name == "-":
		case isStruct && name == "":
			maps.Copy(embedded, jsonFields(inner))
		case !field.IsExported():
		default:
			fields[cmp.Or(name, field.Name)] = field.Type
		}
	}
	maps.Copy(embedded, fields)
	return embedded
}

// embeddedStruct returns the struct type of an embedded field, which may be
// embedded by pointer. encoding/json reads its fields as fields of the outer
// struct.
func embeddedStruct(field reflect.StructField) (reflect.Type, bool) {
	inner := field.Type
	if inner.Kind() == reflect.Pointer {
		inner = inner.Elem()
	}
	return inner, field.Anonymous && inner.Kind() == reflect.Struct
}
