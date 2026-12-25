package scanconfig

import (
	"strings"
	"testing"
)

// A CI step that produced no token can leave a variable with only a newline.
// Ilune must refuse it instead of sending an empty token.
func TestIssuedTokenFromTheEnvironment(t *testing.T) {
	tests := []struct{ value, want string }{
		{value: "\theader.payload.signature\n"},
		{value: "\n", want: "ILUNE_TEST_ID_TOKEN holds only spaces"},
		{value: "", want: "ILUNE_TEST_ID_TOKEN is not set"},
	}
	for _, tt := range tests {
		t.Setenv("ILUNE_TEST_ID_TOKEN", tt.value)
		token, err := issuedToken{Env: "ILUNE_TEST_ID_TOKEN"}.read()
		switch {
		case tt.want == "" && (err != nil || token != "header.payload.signature"):
			t.Errorf("read with %q = %q, %v; want the trimmed token", tt.value, token, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("read with %q: error = %v, want %q", tt.value, err, tt.want)
		}
	}
}
