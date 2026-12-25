package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// maxCursorLength is the longest cursor accepted. An identity's cursor holds a
// name of up to 4096 characters, about 22 KB in base64.
const maxCursorLength = 32 << 10

// encodeCursor makes the "after" value that a client sends to get the next
// page.
func encodeCursor[C any](cursor C) (string, error) {
	data, err := json.Marshal(cursor)
	if err != nil {
		return "", fmt.Errorf("encode the next page's cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// decodeCursor reads an "after" value. No value means the first page. It
// refuses unknown fields, so a cursor from another list is rejected. It also
// refuses an empty cursor such as {}, which would otherwise return the first
// page.
func decodeCursor[C comparable](value *string) (C, error) {
	var cursor, zero C
	if value == nil || *value == "" {
		return zero, nil
	}
	refused := badRequestError{message: "after is not a cursor from a previous page of this list"}
	if len(*value) > maxCursorLength {
		return zero, refused
	}
	data, err := base64.RawURLEncoding.DecodeString(*value)
	if err != nil {
		return zero, refused
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cursor); err != nil || decoder.More() || cursor == zero {
		return zero, refused
	}
	return cursor, nil
}

// One extra row shows whether there is a next page.
func fetchSize(limit int) int32 {
	return int32(limit + 1) //nolint:gosec // G115: limits are at most a few thousand.
}

// trimPage cuts rows to the page size and reports whether there are more.
func trimPage[T any](rows []T, limit int) ([]T, bool) {
	if len(rows) > limit {
		return rows[:limit], true
	}
	return rows, false
}
