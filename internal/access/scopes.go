package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/store/db"
)

// TokenScope limits what an API token's role can do.
type TokenScope string

// The token scopes.
const (
	// ScopeRole allows everything the token's role allows.
	ScopeRole TokenScope = "role"
	// ScopeScanner is for a scanner token. It can only ping, list its scanner's
	// sources and upload to them.
	ScopeScanner TokenScope = "scanner"
)

// Errors about token requests that are safe to show to a caller.
var (
	ErrBadTokenRequest = errors.New("a token's lifetime must be between 1 and 90 days")
	ErrUnknownSource   = errors.New("no such source")
)

// MayUseSource reports whether the caller may act on a source. ScopeRole allows
// any source and ScopeScanner only the scanner's sources. An empty or unknown
// scope allows none.
func (p Principal) MayUseSource(id uuid.UUID) bool {
	switch {
	case !p.Scope.Known():
		return false
	case p.Scope == ScopeScanner:
		return slices.Contains(p.Sources, id)
	default:
		return true
	}
}

// Known reports whether s is ScopeRole or ScopeScanner.
func (s TokenScope) Known() bool {
	return s == ScopeRole || s == ScopeScanner
}

// noteRefusedToken records in the audit log that someone presented a revoked or
// expired token, so that an administrator can see that a leaked token is being
// tried or why a pipeline fails. A token that is both is recorded as revoked,
// because someone chose to stop it. It records each token at most once every
// five minutes. The record is written even if the caller disconnects.
func (s *Service) noteRefusedToken(ctx context.Context, workspace uuid.UUID, raw string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	err := s.Store.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		token, err := q.MarkRefusedTokenPresented(ctx, hash(raw))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		p := Principal{Workspace: workspace, Kind: KindAPIToken, TokenID: token.ID, Name: token.Name}
		action := "api_token.expired_presented"
		if token.Revoked {
			action = "api_token.revoked_presented"
		}
		return Record(ctx, q, p, Event{
			Action: action, Target: token.ID.String(),
			Outcome: OutcomeDenied, Detail: map[string]any{"name": token.Name},
		})
	})
	if err != nil {
		return fmt.Errorf("record a refused token's use: %w", err)
	}
	return nil
}

// TokenHealth counts tokens that are not revoked and expire within the window,
// and expired tokens that were presented during the last window.
type TokenHealth struct {
	Expiring     int64
	ExpiredInUse int64
}

// APITokenHealth counts the workspace's expiring and expired tokens.
func (s *Service) APITokenHealth(
	ctx context.Context, q *db.Queries, now time.Time, window time.Duration,
) (TokenHealth, error) {
	row, err := q.TokenHealth(ctx, db.TokenHealthParams{
		ExpiringBefore: now.Add(window), PresentedAfter: now.Add(-window),
	})
	if err != nil {
		return TokenHealth{}, fmt.Errorf("count expiring API tokens: %w", err)
	}
	return TokenHealth{Expiring: row.Expiring, ExpiredInUse: row.ExpiredInUse}, nil
}
