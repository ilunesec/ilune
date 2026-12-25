package access

import (
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

// The database allows only the role and scanner scopes, so SQL cannot create
// this case.
func TestUsableTokenRefusesUnknownScopes(t *testing.T) {
	for scope, want := range map[string]bool{
		"role": true, "scanner": true, "": false, "upload": false, "Role": false,
	} {
		token := db.FindAPITokenRow{
			Role: "operator", Scope: scope,
			CreatorRole: pgtype.Text{String: "administrator", Valid: true},
		}
		if got := usableToken(token); got != want {
			t.Errorf("a token with scope %q: usable = %v, want %v", scope, got, want)
		}
	}
}

func TestUsableTokenRefusesATokenAboveItsCreator(t *testing.T) {
	for creator, want := range map[string]bool{
		"administrator": true, "operator": true, "viewer": false, "": false,
	} {
		token := db.FindAPITokenRow{
			Role: "operator", Scope: "role",
			CreatorRole: pgtype.Text{String: creator, Valid: creator != ""},
		}
		if got := usableToken(token); got != want {
			t.Errorf("an operator token whose creator is %q: usable = %v, want %v",
				creator, got, want)
		}
	}
}
