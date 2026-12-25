package experimental

import (
	"strings"
	"testing"
)

func TestMissing(t *testing.T) {
	if got := Missing("vault"); !strings.Contains(got, `"vault" is experimental`) ||
		!strings.Contains(got, "-tags experimental") ||
		!strings.Contains(got, "GO_TAGS=experimental") {
		t.Errorf("Missing(vault) = %q, want it to say how to get a build with it", got)
	}
	for _, id := range []string{"entra", "azure", "vualt", ""} {
		if got := Missing(id); got != "" {
			t.Errorf("Missing(%q) = %q, want none", id, got)
		}
	}
}
