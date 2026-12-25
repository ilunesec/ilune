package store

import (
	"context"
	"strings"
	"testing"
)

// The error must not show any part of the value, which could be a secret, such as
// a token put in the wrong file.
func TestOpenDoesNotRepeatAnUnparsableURL(t *testing.T) {
	for _, tt := range []struct{ url, fragment string }{
		{"s3cret-token-value", "s3cret"},
		{"postgres://ilune@db.invalid:5432/db?sslmode=bogus", "db.invalid"},
		{"postgres://ilune@db.invalid/db?connect_timeout=abc", "abc"},
		{"postgres://ilune@ho%zzst/db", "zz"},
		{"postgres://ilune@db.invalid/ilune?target_session_attrs=bogus", "bogus"},
		{"postgres://ilune@db.invalid/ilune?pool_max_conns=bogus", "bogus"},
	} {
		_, err := Open(context.Background(), tt.url)
		if err == nil || strings.Contains(err.Error(), tt.fragment) ||
			!strings.Contains(err.Error(), "could not be parsed as a PostgreSQL connection string") {
			t.Errorf("Open(%q) = %v", tt.url, err)
		}
	}
}
