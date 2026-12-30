// Package access checks who is calling the API and what they may do. It also
// manages API tokens, roles and the bootstrap token, and writes the audit log.
//
// Callers send a bearer token:
//
//   - An Ilune API token includes its workspace ID, which is not a secret.
//     Ilune looks up the token inside that workspace, so row-level security
//     still applies.
//   - Any other token must be an OIDC token from the configured provider.
//     Its user belongs to the default workspace.
package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Errors that are safe to show to a caller. The first two do not say why a
// token was rejected.
var (
	ErrUnauthenticated = errors.New("a valid bearer token is required")
	ErrForbidden       = errors.New("the caller's role does not allow this")
	// ErrLastAdministrator is returned for a change that would leave a
	// workspace without an administrator.
	ErrLastAdministrator = errors.New("a workspace must keep at least one administrator")
)

const (
	apiTokenPrefix = "ilune_"
	//nolint:gosec // G101: a prefix that marks bootstrap tokens, not a credential.
	bootstrapTokenPrefix = "ilune_bootstrap_"
	secretBytes          = 32
	// MaxTokenLifetime is the longest that an API token can be valid.
	MaxTokenLifetime = 90 * 24 * time.Hour
)

// Kinds of principal.
const (
	KindUser     = "user"
	KindAPIToken = "api_token"
	// KindSystem is for actions that Ilune takes itself, such as the
	// scheduler's. Name says which part of Ilune it is.
	KindSystem = "system"
)

// Principal is an authenticated caller. For an API token, Issuer and Subject
// identify the person who created it, and Role is the token's role.
type Principal struct {
	Workspace uuid.UUID
	Kind      string
	Name      string
	Issuer    string
	Subject   string
	TokenID   uuid.UUID
	Role      Role
	// Scope limits what an API token's role can do. A signed-in person has
	// ScopeRole. A scanner token also has its ScannerID and that scanner's
	// Sources.
	Scope     TokenScope
	ScannerID uuid.UUID
	Sources   []uuid.UUID
}

// Actor is how the audit log records the principal.
func (p Principal) Actor() string {
	switch p.Kind {
	case KindAPIToken:
		return "api_token:" + p.TokenID.String()
	case KindSystem:
		return "system:" + p.Name
	default:
		return "user:" + p.Issuer + "#" + p.Subject
	}
}

// ParseActor is the reverse of Actor. It returns false for text that Actor does
// not write. A user's issuer ends at the first "#", because an OIDC issuer URL
// cannot contain one.
func ParseActor(actor string) (Principal, bool) {
	if id, ok := strings.CutPrefix(actor, KindAPIToken+":"); ok {
		tokenID, err := uuid.Parse(id)
		return Principal{Kind: KindAPIToken, TokenID: tokenID}, err == nil
	}
	if name, ok := strings.CutPrefix(actor, KindSystem+":"); ok {
		return Principal{Kind: KindSystem, Name: name}, name != ""
	}
	if user, ok := strings.CutPrefix(actor, KindUser+":"); ok {
		issuer, subject, found := strings.Cut(user, "#")
		return Principal{Kind: KindUser, Issuer: issuer, Subject: subject},
			found && issuer != "" && subject != ""
	}
	return Principal{}, false
}

// Identity is what an OIDC token says about its user.
type Identity struct {
	Issuer  string
	Subject string
	Name    string
	// IssuedAt is when the provider issued the token, to the second. It is zero
	// if the token does not say.
	IssuedAt time.Time
}

// Verifier checks an OIDC token and returns its user.
type Verifier interface {
	Verify(ctx context.Context, raw string) (Identity, error)
}

// Service authenticates callers and manages access.
type Service struct {
	Store    *store.Store
	Verifier Verifier
	// Workspace is the default workspace. OIDC users belong to it.
	Workspace uuid.UUID
	// Accounts manages the local accounts in the bundled sign-in provider, and
	// AccountsIssuer is that provider's issuer. Accounts is nil if local
	// accounts are not configured.
	Accounts       LocalAccounts
	AccountsIssuer string

	// dexSlots limits how many password checks wait on Dex at once. Each one
	// holds a database connection, and a slow Dex must not use them all up.
	dexSlotsOnce sync.Once
	dexSlots     chan struct{}
}

// Authenticate returns who sent the request, from the value of its
// Authorization header.
func (s *Service) Authenticate(ctx context.Context, authorization string) (Principal, error) {
	raw, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok || raw == "" {
		return Principal{}, ErrUnauthenticated
	}
	if strings.HasPrefix(raw, bootstrapTokenPrefix) {
		// The bootstrap token only works for claiming. It cannot call the API.
		return Principal{}, ErrUnauthenticated
	}
	if strings.HasPrefix(raw, apiTokenPrefix) {
		return s.authenticateToken(ctx, raw)
	}
	return s.authenticateUser(ctx, raw)
}

func (s *Service) authenticateToken(ctx context.Context, raw string) (Principal, error) {
	workspace, ok := tokenWorkspace(raw)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	principal := Principal{Workspace: workspace, Kind: KindAPIToken}
	err := s.Store.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		token, err := q.FindAPIToken(ctx, hash(raw))
		if err != nil {
			return err
		}
		if !usableToken(token) {
			return pgx.ErrNoRows
		}
		principal.TokenID, principal.Name, principal.Role = token.ID, token.Name, Role(token.Role)
		principal.Scope, principal.Sources = TokenScope(token.Scope), token.Sources
		principal.ScannerID = token.ScannerID.Bytes
		principal.Issuer, principal.Subject = token.CreatorIssuer, token.CreatorSubject
		return q.TouchAPIToken(ctx, token.ID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, errors.Join(ErrUnauthenticated, s.noteRefusedToken(ctx, workspace, raw))
	}
	if err != nil {
		return Principal{}, fmt.Errorf("look up the API token: %w", err)
	}
	return principal, nil
}

// usableToken reports whether a stored token still works. It does not work if:
//
//   - its creator no longer has at least the token's role, even if
//     revoking the token failed
//   - Ilune does not know its role or its scope
func usableToken(token db.FindAPITokenRow) bool {
	role := Role(token.Role)
	if role.rank() == 0 || !Role(token.CreatorRole.String).AtLeast(role) {
		return false
	}
	return TokenScope(token.Scope).Known()
}

// seenInterval is how often Ilune updates when a person was last seen. Updating
// it on every request would turn every read into a write.
const seenInterval = 5 * time.Minute

func (s *Service) authenticateUser(ctx context.Context, raw string) (Principal, error) {
	identity, err := s.Verifier.Verify(ctx, raw)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	principal := Principal{
		Workspace: s.Workspace, Kind: KindUser,
		Issuer: identity.Issuer, Subject: identity.Subject, Scope: ScopeRole,
	}
	// A local account can be renamed in Ilune, and an ID token issued before the
	// rename still has the old name. So the stored name wins.
	keepName := s.IsLocalAccount(identity)
	err = s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
		var err error
		principal.Role, principal.Name, err = signIn(ctx, q, s.Workspace, identity, keepName)
		return err
	})
	if errors.Is(err, ErrUnauthenticated) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, fmt.Errorf("look up the user's role: %w", err)
	}
	return principal, nil
}

// signIn returns a person's role and stored name. If Ilune has not seen them
// recently or their name changed, it saves them, as pending if they have no
// role. The stored name is kept if the token has no name, or if keepName is
// true and a name is already stored. It returns ErrUnauthenticated, and saves
// nothing, for a token issued before the person's password last changed.
func signIn(
	ctx context.Context, q *db.Queries, workspace uuid.UUID, identity Identity, keepName bool,
) (Role, string, error) {
	user, err := q.FindUser(ctx, db.FindUserParams{
		Issuer: identity.Issuer, Subject: identity.Subject,
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return RoleNone, "", err
	}
	if err == nil && issuedBeforeChange(user.PasswordChangedAt, identity.IssuedAt) {
		return RoleNone, "", ErrUnauthenticated
	}
	if err == nil && seenRecently(user, identity, keepName) {
		return grantedRole(user.Role, user.DisabledAt), user.Name, nil
	}
	seen, err := q.RecordSignIn(ctx, db.RecordSignInParams{
		WorkspaceID: workspace, Issuer: identity.Issuer, Subject: identity.Subject,
		Name: identity.Name, KeepName: keepName,
	})
	return grantedRole(seen.Role, seen.DisabledAt), seen.Name, err
}

// issuedBeforeChange reports whether a token is older than the person's
// password. A token's time has whole seconds, so one issued in the second of the
// change passes. A token that does not say when it was issued counts as old.
func issuedBeforeChange(changed pgtype.Timestamptz, issuedAt time.Time) bool {
	return changed.Valid && issuedAt.Before(changed.Time.Truncate(time.Second))
}

// seenRecently reports whether the person's record is still up to date. It is
// if they were seen within seenInterval and their name has not changed.
func seenRecently(user db.FindUserRow, identity Identity, keepName bool) bool {
	sameName := identity.Name == "" || identity.Name == user.Name || (keepName && user.Name != "")
	return sameName && user.LastSeenAt.Valid && time.Since(user.LastSeenAt.Time) < seenInterval
}

// grantedRole returns the role that a person signs in with. A disabled person
// has no role until a password reset enables them again, even if a role is
// granted before that. The reset also refuses the ID tokens from before it.
func grantedRole(role pgtype.Text, disabledAt pgtype.Timestamptz) Role {
	if disabledAt.Valid {
		return RoleNone
	}
	return Role(role.String)
}

func newToken(prefix string) (string, error) {
	secret := make([]byte, secretBytes)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate a token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(secret), nil
}

// apiTokenPrefixFor puts the workspace ID in the token, so that Ilune can look
// up the token inside that workspace. The ID is not a secret.
func apiTokenPrefixFor(workspace uuid.UUID) string {
	return apiTokenPrefix + hex.EncodeToString(workspace[:]) + "_"
}

func tokenWorkspace(raw string) (uuid.UUID, bool) {
	rest := strings.TrimPrefix(raw, apiTokenPrefix)
	encoded, _, ok := strings.Cut(rest, "_")
	if !ok || len(encoded) != 32 {
		return uuid.Nil, false
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return uuid.Nil, false
	}
	workspace, err := uuid.FromBytes(decoded)
	return workspace, err == nil && workspace != uuid.Nil
}

// hash is how Ilune stores tokens. A fast hash is safe, because a token has 256
// random bits and cannot be guessed.
func hash(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// Audit outcomes.
const (
	OutcomeSucceeded = "succeeded"
	OutcomeDenied    = "denied"
	OutcomeFailed    = "failed"
)

// Event is one audit log entry.
type Event struct {
	Action  string
	Target  string
	Outcome string
	Detail  map[string]any
}

// Record writes an audit event in the caller's workspace transaction.
func Record(ctx context.Context, q *db.Queries, p Principal, event Event) error {
	detail := event.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	encoded, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("encode audit detail: %w", err)
	}
	return q.RecordAudit(ctx, db.RecordAuditParams{
		WorkspaceID: p.Workspace, Actor: p.Actor(), Action: event.Action,
		Target: event.Target, Outcome: event.Outcome, Detail: encoded,
	})
}

// auditTimeout limits an audit write. The write continues after the request
// ends, so refused requests must not pile up if the database is stuck.
const auditTimeout = 5 * time.Second

// Audit records an event for an action that has no transaction.
func (s *Service) Audit(ctx context.Context, p Principal, event Event) error {
	// A caller who disconnects right after a refusal must not be able to stop
	// it being recorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		return Record(ctx, q, p, event)
	})
}
