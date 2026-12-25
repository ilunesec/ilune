package server

import (
	"context"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

// EntryAccessOf is accessOf for an entry of class with these scopes, so a test
// can time the lookup without the API's per-request database limit.
func EntryAccessOf(
	ctx context.Context, q *db.Queries, class string, scopes, earlier []string,
) ([]apiserver.EntryAccess, error) {
	return accessOf(ctx, q, entryContent{
		Class: class, AccessScopes: scopes, EarlierAccessScopes: earlier,
	})
}
