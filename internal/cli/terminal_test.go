package cli

import (
	"errors"
	"fmt"
	"testing"
)

func TestEscapeControl(t *testing.T) {
	tests := map[string]string{
		"plain text, \"quoted\" and C:\\path": "plain text, \"quoted\" and C:\\path",
		"Zürich 東京 😀":                         "Zürich 東京 😀",
		"one\ntwo\r\tthree":                   `one\ntwo\r\tthree`,
		"\x1b]52;c;cGFzdGU=\x07":              `\x1b]52;c;cGFzdGU=\x07`,
		"\x7f and \u0085":                     `\x7f and \x85`,
		"admin\u202egnp.exe":                  `admin\u202egnp.exe`,
		"zw\u200bsp\ufeff\u2028x":             `zw\u200bsp\ufeff\u2028x`,
		"tag\U000e0041":                       `tag\U000e0041`,
		"a\x9b2Jb":                            `a\x9b2Jb`,
		"a\x9b2J\nb":                          `a\x9b2J\nb`,
	}
	for text, want := range tests {
		if got := EscapeControl(text); got != want {
			t.Errorf("EscapeControl(%q) = %q, want %q", text, got, want)
		}
	}
}

// Only the line breaks between joined errors are kept.
func TestEscapeError(t *testing.T) {
	forged := errors.New("vault \"a\nRun forged: complete.\"\x1b[2K")
	joined := errors.Join(errors.New("first"), fmt.Errorf("second: %w", forged))
	want := "first\nsecond: vault \"a\\nRun forged: complete.\"\\x1b[2K"
	if got := EscapeError(joined); got != want {
		t.Errorf("EscapeError = %q, want %q", got, want)
	}
}

// An error that wraps two others with %w has text of its own, which must not be
// lost.
func TestEscapeErrorKeepsTheWrappersText(t *testing.T) {
	refused := errors.New("upload refused")
	err := fmt.Errorf("%w: the header names \"a\nb\": %w", refused, errors.New("bad"))
	want := `upload refused: the header names "a\nb": bad`
	if got := EscapeError(err); got != want {
		t.Errorf("EscapeError = %q, want %q", got, want)
	}
}
