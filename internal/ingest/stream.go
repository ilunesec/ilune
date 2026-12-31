package ingest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ilunesec/ilune/record"
)

// maxLineBytes is the longest line allowed in an upload.
const maxLineBytes = 16 << 20

// streamReader reads an upload line by line and checks each line.
type streamReader struct {
	scanner *bufio.Scanner
	line    int
}

func newStreamReader(r io.Reader) *streamReader {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	return &streamReader{scanner: scanner}
}

// next returns the next line, or io.EOF at the end of the stream.
func (s *streamReader) next() (record.Line, error) {
	line, _, err := s.nextWithText()
	return line, err
}

// nextWithText returns the next line and its original text. The text is valid
// only until the next read.
func (s *streamReader) nextWithText() (record.Line, []byte, error) {
	if !s.scanner.Scan() {
		if err := s.scanner.Err(); err != nil {
			return nil, nil, fmt.Errorf("read line %d: %w", s.line+1, err)
		}
		return nil, nil, io.EOF
	}
	s.line++
	text := s.scanner.Bytes()
	line, err := record.Decode(text)
	if err != nil {
		return nil, nil, fmt.Errorf("line %d: %w", s.line, err)
	}
	return line, text, nil
}

// nextStored returns the next spooled record with long text cut to the limit,
// which is how it is stored. It also returns the length of the original line.
func (s *streamReader) nextStored() (record.Line, int, error) {
	line, text, err := s.nextWithText()
	if err != nil {
		return nil, 0, err
	}
	return record.Bounded(line), len(text), nil
}

func (s *streamReader) header() (record.Header, error) {
	line, err := s.next()
	if errors.Is(err, io.EOF) {
		return record.Header{}, errors.New("the file is empty")
	}
	if err != nil {
		return record.Header{}, err
	}
	header, ok := line.(record.Header)
	if !ok {
		return record.Header{}, fmt.Errorf("line 1 is a %s, but a stream starts with its header",
			line.LineType())
	}
	return header, nil
}

// maxStoredWarnings is how many warning lines are kept for a run. All warnings
// still count towards the outcome and the statistics.
const maxStoredWarnings = 1000

// received is what an upload sent after its header.
type received struct {
	counts     map[record.Type]int
	assertions []record.Assertion
	// asserted holds the units in assertions, for fast lookup.
	asserted map[record.Unit]bool
	// warnings adds up the counts of all warning lines, but warningLines keeps
	// only the first maxStoredWarnings lines.
	warnings     int
	warningLines []record.Warning
	// unreadable counts, for each unit, the dates that cannot be used.
	unreadable map[record.Unit]int
	trailer    *record.Trailer
	owners     ownerStates
}

func newReceived() received {
	return received{
		counts: map[record.Type]int{}, asserted: map[record.Unit]bool{},
		unreadable: map[record.Unit]int{},
	}
}

// describe returns the unit and kind of a data record, and the two ends of a
// relationship.
func describe(line record.Line) (unit record.Unit, kind, from, to string) {
	switch typed := line.(type) {
	case record.Identity:
		return typed.Unit, typed.Kind, "", ""
	case record.Credential:
		return typed.Unit, string(typed.Kind), "", ""
	case record.SecretEntry:
		return typed.Unit, typed.Kind, "", ""
	case record.Relationship:
		return typed.Unit, string(typed.Rel), typed.From.Key, typed.To.Key
	case record.Usage:
		return typed.Unit, "usage", "", ""
	default:
		return "", "", "", ""
	}
}

func attributesOf(line record.Line) map[string]any {
	switch typed := line.(type) {
	case record.Identity:
		return typed.Attributes
	case record.Credential:
		return typed.Attributes
	case record.SecretEntry:
		return typed.Attributes
	case record.Relationship:
		return typed.Attributes
	default:
		return nil
	}
}

func keyOf(line record.Line) string {
	switch typed := line.(type) {
	case record.Identity:
		return typed.Key
	case record.Credential:
		return typed.Key
	case record.SecretEntry:
		return typed.Key
	case record.Relationship:
		return typed.Key
	case record.Usage:
		return typed.Key
	default:
		return ""
	}
}

func marshal(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode %T: %w", value, err)
	}
	return data, nil
}

func unmarshal(data []byte, value any) error {
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("decode %T: %w", value, err)
	}
	return nil
}
