package cli

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// EscapeControl makes text safe to print to a terminal. Characters that a
// terminal would not print as they are, such as newlines and escape codes, are
// written as Go's %q writes them (\n, \x1b). This stops text from a source, a
// scan file or a control plane from adding lines, sending escape sequences or
// reordering the output. Invalid UTF-8 bytes show as \x and their value. Quotes
// and backslashes are not changed.
func EscapeControl(text string) string {
	if !strings.ContainsFunc(text, needsEscape) && utf8.ValidString(text) {
		return text
	}
	var b strings.Builder
	for len(text) > 0 {
		r, size := utf8.DecodeRuneInString(text)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, text[0])
		case needsEscape(r):
			b.WriteString(escapeRune(r))
		default:
			b.WriteRune(r)
		}
		text = text[size:]
	}
	return b.String()
}

// EscapeError is EscapeControl for an error message. Errors joined with
// errors.Join stay on separate lines. A line break inside one error is escaped.
// An error that wraps others and adds its own text is escaped as one piece, so
// the text is kept.
func EscapeError(err error) string {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return EscapeControl(err.Error())
	}
	var parts, raw []string
	for _, part := range joined.Unwrap() {
		if part != nil {
			parts = append(parts, EscapeError(part))
			raw = append(raw, part.Error())
		}
	}
	if strings.Join(raw, "\n") != err.Error() {
		return EscapeControl(err.Error())
	}
	return strings.Join(parts, "\n")
}

func needsEscape(r rune) bool {
	return !strconv.IsPrint(r)
}

func escapeRune(r rune) string {
	switch {
	case r == '\n':
		return `\n`
	case r == '\r':
		return `\r`
	case r == '\t':
		return `\t`
	case r < 0x100:
		return fmt.Sprintf(`\x%02x`, r)
	case r <= 0xffff:
		return fmt.Sprintf(`\u%04x`, r)
	default:
		return fmt.Sprintf(`\U%08x`, r)
	}
}
