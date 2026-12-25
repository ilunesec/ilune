package access

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

// ErrOwnRole means an administrator tried to change or remove their own role.
// This stops them from locking themselves out. Another administrator can do it.
var ErrOwnRole = errors.New("administrators cannot change their own role")

// SetRole gives a person a role. The person does not need to have signed in
// yet, and name is shown until they do. Lowering a role revokes the person's
// tokens above the new role. Setting the role they already have does nothing
// and is not audited.
func (s *Service) SetRole(ctx context.Context, p Principal, identity Identity, role Role) error {
	if role == RoleNone {
		return errors.New("SetRole needs a role; RemoveRole takes one away")
	}
	return s.changeRole(ctx, p, identity, role)
}

// RemoveRole removes a person's role, which makes them pending, and revokes all
// their tokens.
func (s *Service) RemoveRole(ctx context.Context, p Principal, identity Identity) error {
	return s.changeRole(ctx, p, identity, RoleNone)
}

// changeRole sets or removes a role, revokes tokens above it and records both,
// all in one transaction.
func (s *Service) changeRole(ctx context.Context, p Principal, identity Identity, role Role) error {
	if identity.Issuer == p.Issuer && identity.Subject == p.Subject {
		return ErrOwnRole
	}
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		previous, err := lockedRole(ctx, q, identity)
		if err != nil {
			return err
		}
		if role == RoleNone && previous == RoleNone {
			return ErrNotFound
		}
		if role == previous {
			return nil
		}
		return applyRoleChange(ctx, q, p, roleChange{
			identity: identity, previous: previous, next: role,
		})
	})
}

func applyRoleChange(ctx context.Context, q *db.Queries, p Principal, change roleChange) error {
	if err := writeRole(ctx, q, p, change); err != nil {
		return err
	}
	revoked, err := revokeTokensAbove(ctx, q, p, db.RevokeTokensAboveParams{
		CreatorIssuer: change.identity.Issuer, CreatorSubject: change.identity.Subject,
		NewRole: pgtype.Text{String: string(change.next), Valid: change.next != RoleNone},
	})
	if err != nil {
		return fmt.Errorf("revoke the person's tokens: %w", err)
	}
	return Record(ctx, q, p, change.event(revoked))
}

// lockedRole locks role changes in the workspace until the transaction ends,
// then returns the person's role. It returns RoleNone for a pending or unknown
// person.
func lockedRole(ctx context.Context, q *db.Queries, identity Identity) (Role, error) {
	if err := q.LockAdministrators(ctx); err != nil {
		return RoleNone, fmt.Errorf("lock the roles: %w", err)
	}
	role, err := q.CurrentRole(ctx, db.CurrentRoleParams{
		Issuer: identity.Issuer, Subject: identity.Subject,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RoleNone, nil
	}
	if err != nil {
		return RoleNone, fmt.Errorf("read the person's role: %w", err)
	}
	return Role(role.String), nil
}

// roleChange is a role before and after a change. RoleNone means no role.
type roleChange struct {
	identity       Identity
	previous, next Role
}

// writeRole stores the new role. It refuses to remove the last administrator.
func writeRole(ctx context.Context, q *db.Queries, p Principal, change roleChange) error {
	who := change.identity
	var err error
	if change.next == RoleNone {
		_, err = q.RemoveRole(ctx, db.RemoveRoleParams{Issuer: who.Issuer, Subject: who.Subject})
	} else {
		err = q.SetRole(ctx, db.SetRoleParams{
			WorkspaceID: p.Workspace, Issuer: who.Issuer, Subject: who.Subject,
			Name: who.Name, Role: string(change.next), GrantedBy: p.Actor(),
		})
	}
	if err != nil || change.previous != RoleAdministrator || change.next == RoleAdministrator {
		return err
	}
	return keepAnAdministrator(ctx, q)
}

func keepAnAdministrator(ctx context.Context, q *db.Queries) error {
	remaining, err := q.CountAdministrators(ctx)
	if err != nil {
		return fmt.Errorf("count the administrators: %w", err)
	}
	if remaining == 0 {
		return ErrLastAdministrator
	}
	return nil
}

func (c roleChange) event(revoked int64) Event {
	action := "user.role_set"
	if c.next == RoleNone {
		action = "user.role_removed"
	}
	detail := map[string]any{"previous": c.previous, "tokens_revoked": revoked}
	if c.next != RoleNone {
		detail["role"] = c.next
	}
	return Event{
		Action: action, Target: c.identity.Issuer + "#" + c.identity.Subject,
		Outcome: OutcomeSucceeded, Detail: detail,
	}
}
