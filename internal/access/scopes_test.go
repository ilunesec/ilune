package access_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
)

// An unknown scope must not allow any source.
func TestMayUseSourceByScope(t *testing.T) {
	listed, other := uuid.New(), uuid.New()
	for _, test := range []struct {
		scope         access.TokenScope
		listed, other bool
	}{
		{scope: access.ScopeRole, listed: true, other: true},
		{scope: access.ScopeScanner, listed: true, other: false},
		{scope: "", listed: false, other: false},
		{scope: "upload", listed: false, other: false},
		{scope: "Role", listed: false, other: false},
	} {
		p := access.Principal{Scope: test.scope, Sources: []uuid.UUID{listed}}
		if got := p.MayUseSource(listed); got != test.listed {
			t.Errorf("scope %q on a listed source = %v, want %v", test.scope, got, test.listed)
		}
		if got := p.MayUseSource(other); got != test.other {
			t.Errorf("scope %q on another source = %v, want %v", test.scope, got, test.other)
		}
	}
}
