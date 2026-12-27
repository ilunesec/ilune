package server

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/oapi-codegen/runtime"
)

// How much of an unknown field's name an error repeats. The caller chose the
// name, so it can be very long.
const maxFieldName = 64

// strictJSON is how the generated handlers read and write JSON bodies. Unlike
// the default, it refuses a field that the contract does not have, because a
// misspelled field would otherwise be dropped without a word. It does not
// decode the record stream of an upload.
type strictJSON struct{ runtime.StdJSONCodec }

// The codec is global to the process, so it is set once, before any request.
func init() { runtime.SetJSONCodec(strictJSON{}) }

// MarshalWrite streams a response, as the default codec does.
func (strictJSON) MarshalWrite(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}

// UnmarshalRead reads a request body.
func (strictJSON) UnmarshalRead(r io.Reader, v any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	return shortenFieldName(decoder.Decode(v))
}

// encoding/json has no error type for an unknown field, only this message.
func shortenFieldName(err error) error {
	if err == nil {
		return nil
	}
	quoted, ok := strings.CutPrefix(err.Error(), "json: unknown field ")
	if !ok {
		return err
	}
	name, unquoteErr := strconv.Unquote(quoted)
	if unquoteErr != nil || len([]rune(name)) <= maxFieldName {
		return err
	}
	return fmt.Errorf("json: unknown field %q", string([]rune(name)[:maxFieldName])+"...")
}
