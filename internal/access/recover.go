package access

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/store/db"
)

// ActionAdministratorRecovered is the audit action for ilune-server
// recover-admin giving someone the Administrator role back.
const ActionAdministratorRecovered = "user.administrator_recovered"

// ErrSeveralToRecover means that more than one person has the email address, so
// Ilune cannot tell which one to recover.
var ErrSeveralToRecover = errors.New("more than one person in Ilune has this email address")

// ErrRecoveryNotGranted means the password and one-time code were reset, but
// the Administrator role was not granted. The message is safe to show. The new
// password is not shown, so nobody can sign in to the account until you run the
// recovery again.
var ErrRecoveryNotGranted = errors.New("the account's password and one-time code were reset, " +
	"but granting the Administrator role failed, so the new password is not shown; " +
	"run the recovery again")

// Recovery is the result of a recovery. Password is set only for a local
// account, and Ilune does not store it.
type Recovery struct {
	Identity Identity
	Local    bool
	Password string
}

// RecoverAdministrator gives the Administrator role back to one person, for
// when no administrator can sign in. Exactly one of the candidates must be
// known to Ilune. Only a principal of kind system can do this, and the API never
// creates one.
//
// A local account first gets a new password, its sessions end and its one-time
// code is removed. A person from another provider keeps their sign-in there.
// The role is granted last, so it is never given to an account whose old
// password still works.
//
// Once the first change starts, the rest runs even if the caller disconnects.
// The password is returned only if every step succeeded and was recorded.
func (s *Service) RecoverAdministrator(
	ctx context.Context, p Principal, candidates []Identity,
) (Recovery, error) {
	if p.Kind != KindSystem {
		return Recovery{}, ErrForbidden
	}
	identity, err := s.recoveryTarget(ctx, p, candidates)
	if err != nil {
		return Recovery{}, err
	}
	if err := ctx.Err(); err != nil {
		return Recovery{}, err
	}
	// Each step below has its own time limit.
	started := context.WithoutCancel(ctx)
	recovery := Recovery{Identity: identity, Local: s.IsLocalAccount(identity)}
	if recovery.Local {
		if recovery.Password, err = s.resetForRecovery(started, p, identity); err != nil {
			return Recovery{}, err
		}
	}
	grant, cancel := detached(started)
	defer cancel()
	if err := s.grantRecovered(grant, p, recovery); err != nil {
		if recovery.Local {
			return Recovery{}, fmt.Errorf("%w: %w", ErrRecoveryNotGranted, err)
		}
		return Recovery{}, err
	}
	return recovery, nil
}

// recoveryTarget returns the only candidate that Ilune knows, with the name that
// Ilune shows.
func (s *Service) recoveryTarget(
	ctx context.Context, p Principal, candidates []Identity,
) (Identity, error) {
	var found []Identity
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		for _, candidate := range candidates {
			user, err := q.FindUser(ctx, db.FindUserParams{
				Issuer: candidate.Issuer, Subject: candidate.Subject,
			})
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("look up the person: %w", err)
			}
			candidate.Name = user.Name
			found = append(found, candidate)
		}
		return nil
	})
	switch {
	case err != nil:
		return Identity{}, err
	case len(found) == 0:
		return Identity{}, ErrNotFound
	case len(found) > 1:
		return Identity{}, ErrSeveralToRecover
	}
	return found[0], nil
}

// resetForRecovery sets a new password, which also enables the account and ends
// its sessions. Then it removes the one-time code.
func (s *Service) resetForRecovery(
	ctx context.Context, p Principal, identity Identity,
) (string, error) {
	password, err := s.ResetLocalPassword(ctx, p, identity)
	if err != nil {
		return "", err
	}
	if err := s.ResetLocalMFA(ctx, p, identity); err != nil {
		return "", fmt.Errorf("the password was reset, but clearing the one-time code "+
			"failed, so the new password is not shown; run the recovery again: %w", err)
	}
	return password, nil
}

// grantRecovered grants the Administrator role and records the recovery in one
// transaction. An existing Administrator grant is left as it is. Only local
// accounts can be disabled, and the password reset has already enabled the
// account.
func (s *Service) grantRecovered(ctx context.Context, p Principal, recovery Recovery) error {
	identity := recovery.Identity
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		previous, err := lockedRole(ctx, q, identity)
		if err != nil {
			return err
		}
		if previous != RoleAdministrator {
			if err := applyRoleChange(ctx, q, p, roleChange{
				identity: identity, previous: previous, next: RoleAdministrator,
			}); err != nil {
				return err
			}
		}
		return Record(ctx, q, p, Event{
			Action: ActionAdministratorRecovered, Target: identity.Issuer + "#" + identity.Subject,
			Outcome: OutcomeSucceeded, Detail: map[string]any{
				"previous": previous, "local_account": recovery.Local,
				"password_reset": recovery.Local,
			},
		})
	})
}
