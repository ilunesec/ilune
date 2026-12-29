package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

// ErrNotFound means that the token or person does not exist, or that the caller
// may not see it.
var ErrNotFound = errors.New("not found")

// ErrInvalidClaim means that the bootstrap token is wrong or used, or that the
// workspace already has an administrator. The caller is not told which.
var ErrInvalidClaim = errors.New("the bootstrap token is not valid")

// IssueBootstrapToken creates a bootstrap token, which replaces any earlier
// one. It returns "" if the workspace already has an administrator.
func (s *Service) IssueBootstrapToken(ctx context.Context) (string, error) {
	var token string
	err := s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
		count, err := q.CountAdministrators(ctx)
		if err != nil || count > 0 {
			return err
		}
		token, err = newToken(bootstrapTokenPrefix)
		if err != nil {
			return err
		}
		return q.ReplaceBootstrapToken(ctx, db.ReplaceBootstrapTokenParams{
			WorkspaceID: s.Workspace, TokenHash: hash(token),
		})
	})
	if err != nil {
		return "", fmt.Errorf("issue the bootstrap token: %w", err)
	}
	return token, nil
}

// BootstrapOpen reports whether the bootstrap token can still be claimed, which
// means the workspace has no administrator yet.
func (s *Service) BootstrapOpen(ctx context.Context, workspace uuid.UUID) (bool, error) {
	var count int64
	err := s.Store.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		var err error
		count, err = q.CountAdministrators(ctx)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("count the administrators of workspace %s: %w", workspace, err)
	}
	return count == 0, nil
}

const actionBootstrapClaimed = "bootstrap.claimed"

var claimGuesses = guessLimit{
	actions: []string{actionBootstrapClaimed},
	busy:    ErrClaimInProgress, spent: ErrTooManyClaims,
}

// ClaimBootstrap makes a signed-in user the first administrator. The claim, or
// its refusal, and the audit record are saved together. It finishes even if the
// caller disconnects, so that every wrong token is counted. The limit counts
// per person, so that one person's wrong tokens do not stop another's claim.
func (s *Service) ClaimBootstrap(ctx context.Context, p Principal, token string) error {
	if p.Kind != KindUser {
		return ErrForbidden
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	claimed := false
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if err := claimGuesses.allow(ctx, q, p); err != nil {
			return err
		}
		var err error
		claimed, err = claim(ctx, q, p, token)
		if err != nil {
			return fmt.Errorf("claim the bootstrap token: %w", err)
		}
		if claimed {
			return nil
		}
		return Record(ctx, q, p, Event{Action: actionBootstrapClaimed, Outcome: OutcomeDenied})
	})
	if err == nil && !claimed {
		err = ErrInvalidClaim
	}
	return err
}

// claim uses up the bootstrap token and grants the Administrator role. It does
// nothing if the token is wrong or there is already an administrator.
func claim(ctx context.Context, q *db.Queries, p Principal, token string) (bool, error) {
	count, err := q.CountAdministrators(ctx)
	if err != nil || count > 0 {
		return false, err
	}
	rows, err := q.ClaimBootstrapToken(ctx, db.ClaimBootstrapTokenParams{
		TokenHash: hash(token), ClaimedBy: pgtype.Text{String: p.Actor(), Valid: true},
	})
	if err != nil || rows != 1 {
		return false, err
	}
	err = q.SetRole(ctx, db.SetRoleParams{
		WorkspaceID: p.Workspace, Issuer: p.Issuer, Subject: p.Subject, Name: p.Name,
		Role: string(RoleAdministrator), GrantedBy: "bootstrap",
	})
	if err != nil {
		return false, err
	}
	return true, Record(ctx, q, p, Event{Action: actionBootstrapClaimed, Outcome: OutcomeSucceeded})
}

// CreatedToken is a new API token. Value is shown once and is not stored.
type CreatedToken struct {
	ID    uuid.UUID
	Name  string
	Value string
	Role  Role
	Scope TokenScope
	// ScannerID is set only for a scanner token.
	ScannerID uuid.UUID
	CreatedAt time.Time
	ExpiresAt time.Time
}

// TokenRequest describes the API token a person asks for.
type TokenRequest struct {
	Name     string
	Lifetime time.Duration
	// Role is the token's role. RoleNone means the caller's role.
	Role Role
}

// ErrTokenRoleAboveCaller means that the requested role is above the creator's
// role or is not a role. The API rejects unknown roles before this.
var ErrTokenRoleAboveCaller = errors.New("a token's role cannot be above your own role")

// CreateAPIToken creates an API token with the requested role, or with the
// caller's role. Only a person with a role can create a token, and not above
// their own role. A token cannot create tokens, because they would keep working
// after it was revoked. To create a scanner token, add a scanner.
func (s *Service) CreateAPIToken(
	ctx context.Context, p Principal, request TokenRequest,
) (CreatedToken, error) {
	if err := checkTokenRequest(p, request); err != nil {
		return CreatedToken{}, err
	}
	role := cmp.Or(request.Role, p.Role)
	if role.rank() == 0 || !p.Role.AtLeast(role) {
		return CreatedToken{}, ErrTokenRoleAboveCaller
	}
	var created CreatedToken
	err := s.inTokenTx(ctx, p, p.Role, func(tq tokenQueries) error {
		var err error
		created, err = insertToken(ctx, tq, p, request, tokenGrant{role: role, scope: ScopeRole})
		return err
	})
	if err != nil {
		return CreatedToken{}, fmt.Errorf("create an API token: %w", err)
	}
	return created, nil
}

// tokenGrant is what a new token may do. scanner is set only for a scanner
// token.
type tokenGrant struct {
	role    Role
	scope   TokenScope
	scanner uuid.UUID
}

// tokenQueries marks a transaction that may create tokens. Only inTokenTx
// should create one, so that the role check has run. The compiler cannot
// enforce this inside the package.
type tokenQueries struct{ *db.Queries }

// inTokenTx runs fn in a transaction that may create tokens. Before fn runs, it
// locks role changes and checks that the caller still has at least role. Both
// matter:
//
//   - A token created while its creator is being demoted would not be
//     revoked, and would work again if the role came back.
//   - A demotion locks roles before scanners. Locking them in the other
//     order could deadlock.
func (s *Service) inTokenTx(
	ctx context.Context, p Principal, role Role, fn func(tokenQueries) error,
) error {
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if err := q.LockAdministrators(ctx); err != nil {
			return fmt.Errorf("lock the roles: %w", err)
		}
		user, err := q.FindUser(ctx, db.FindUserParams{Issuer: p.Issuer, Subject: p.Subject})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return fmt.Errorf("read the caller's role: %w", err)
		}
		// A disabled account has no role, the same as at sign-in.
		if !grantedRole(user.Role, user.DisabledAt).AtLeast(role) {
			return ErrForbidden
		}
		return fn(tokenQueries{q})
	})
}

// insertToken stores a new token and records it. It needs a transaction from
// inTokenTx.
func insertToken(
	ctx context.Context, q tokenQueries, p Principal, request TokenRequest, grant tokenGrant,
) (CreatedToken, error) {
	value, err := newToken(apiTokenPrefixFor(p.Workspace))
	if err != nil {
		return CreatedToken{}, err
	}
	created := CreatedToken{
		Name: request.Name, Value: value, Role: grant.role, Scope: grant.scope,
		ScannerID: grant.scanner,
		ExpiresAt: time.Now().Add(request.Lifetime).UTC(),
	}
	row, err := q.CreateAPIToken(ctx, db.CreateAPITokenParams{
		WorkspaceID: p.Workspace, Name: request.Name, TokenHash: hash(value),
		CreatedBy: p.Actor(), CreatorIssuer: p.Issuer, CreatorSubject: p.Subject,
		Role: string(grant.role), Scope: string(grant.scope),
		ScannerID: pgtype.UUID{Bytes: grant.scanner, Valid: grant.scanner != uuid.Nil},
		ExpiresAt: created.ExpiresAt,
	})
	if err != nil {
		return CreatedToken{}, err
	}
	created.ID, created.CreatedAt = row.ID, row.CreatedAt
	detail := map[string]any{
		"name": request.Name, "role": grant.role, "scope": grant.scope,
		"expires_at": created.ExpiresAt,
	}
	if grant.scanner != uuid.Nil {
		detail["scanner"] = grant.scanner
	}
	return created, Record(ctx, q.Queries, p, Event{
		Action: "api_token.created", Target: row.ID.String(), Outcome: OutcomeSucceeded,
		Detail: detail,
	})
}

// checkTokenRequest refuses a request unless it comes from a person with a role
// and the lifetime is allowed.
func checkTokenRequest(p Principal, request TokenRequest) error {
	if p.Kind != KindUser || p.Role == RoleNone {
		return ErrForbidden
	}
	if request.Lifetime <= 0 || request.Lifetime > MaxTokenLifetime {
		return ErrBadTokenRequest
	}
	return nil
}

// resolveSources turns source names and IDs into IDs, without duplicates.
func resolveSources(ctx context.Context, q *db.Queries, refs []string) ([]uuid.UUID, error) {
	if len(refs) == 0 {
		return []uuid.UUID{}, nil
	}
	rows, err := q.ResolveSources(ctx, refs)
	if err != nil {
		return nil, fmt.Errorf("look up the sources: %w", err)
	}
	found := map[string]uuid.UUID{}
	for _, row := range rows {
		found[row.ID.String()], found[row.Name] = row.ID, row.ID
	}
	var ids []uuid.UUID
	for _, ref := range refs {
		id, ok := found[ref]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSource, ref)
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// tokenOwner limits a caller to their own tokens, or does not limit them if
// they are an administrator. For an API token, the owner is the person who
// created it.
func tokenOwner(p Principal) (issuer, subject pgtype.Text) {
	if p.Role.AtLeast(RoleAdministrator) {
		return pgtype.Text{}, pgtype.Text{}
	}
	return pgtype.Text{String: p.Issuer, Valid: true}, pgtype.Text{String: p.Subject, Valid: true}
}

// ListAPITokens returns all tokens to an administrator. Others see the tokens
// they created. The newest come first.
func (s *Service) ListAPITokens(ctx context.Context, p Principal) ([]db.ListAPITokensRow, error) {
	var rows []db.ListAPITokensRow
	issuer, subject := tokenOwner(p)
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		var err error
		rows, err = q.ListAPITokens(ctx, db.ListAPITokensParams{
			CreatorIssuer: issuer, CreatorSubject: subject,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	return rows, nil
}

// RevokeAPIToken revokes a token. It returns ErrNotFound if the token is
// unknown or already revoked, belongs to someone else and the caller is not an
// administrator, or has a role above the caller's.
//
// The role rule matters for API tokens. Without it, a leaked Viewer token could
// revoke its creator's Administrator tokens or retire their scanners.
func (s *Service) RevokeAPIToken(ctx context.Context, p Principal, id uuid.UUID) error {
	issuer, subject := tokenOwner(p)
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if err := q.LockScannersOfTokens(ctx, []uuid.UUID{id}); err != nil {
			return err
		}
		revoked, err := q.RevokeAPIToken(ctx, db.RevokeAPITokenParams{
			ID: id, CreatorIssuer: issuer, CreatorSubject: subject, MaxRole: string(p.Role),
		})
		if err != nil {
			return err
		}
		if len(revoked) == 0 {
			return ErrNotFound
		}
		if err := retireScannersWithoutTokens(ctx, q, p, revoked); err != nil {
			return err
		}
		return Record(ctx, q, p, Event{
			Action: "api_token.revoked", Target: id.String(), Outcome: OutcomeSucceeded,
		})
	})
}

// revokeTokensAbove revokes the person's tokens above their new role. It also
// retires scanners that have no working token left. It returns the number of
// tokens revoked.
func revokeTokensAbove(
	ctx context.Context, q *db.Queries, p Principal, params db.RevokeTokensAboveParams,
) (int64, error) {
	if err := q.LockScannersOfCreator(ctx, db.LockScannersOfCreatorParams{
		CreatorIssuer: params.CreatorIssuer, CreatorSubject: params.CreatorSubject,
	}); err != nil {
		return 0, err
	}
	revoked, err := q.RevokeTokensAbove(ctx, params)
	if err != nil {
		return 0, err
	}
	return int64(len(revoked)), retireScannersWithoutTokens(ctx, q, p, revoked)
}

// retireScannersWithoutTokens retires every scanner that the revoked tokens
// leave without a working token. It cancels their scan requests and records
// each one. The scanners must already be locked (see LockScanners*), so that a
// replacement token is not missed.
func retireScannersWithoutTokens(
	ctx context.Context, q *db.Queries, p Principal, revoked []uuid.UUID,
) error {
	retired, err := q.RetireScannersWithoutTokens(ctx, revoked)
	if err != nil {
		return fmt.Errorf("retire the tokens' scanners: %w", err)
	}
	for _, id := range retired {
		if err := cancelScanRequests(ctx, q, id); err != nil {
			return err
		}
		if err := Record(ctx, q, p, Event{
			Action: "scanner.retired", Target: id.String(), Outcome: OutcomeSucceeded,
			Detail: map[string]any{"reason": "its last usable token was revoked"},
		}); err != nil {
			return err
		}
	}
	return nil
}
