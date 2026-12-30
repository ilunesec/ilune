package access

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Errors about local accounts that are safe to show to a caller.
var (
	ErrLocalAccountsOff = errors.New("local accounts are not configured on this control plane")
	ErrNotLocalAccount  = errors.New("this person signs in through another provider, " +
		"not a local account")
	ErrOwnAccount = errors.New("administrators cannot disable or delete their own account")
	// ErrResetNotRecorded means Dex reset the password, but Ilune could not
	// record it. Its message is safe to return. The wrapped error is not.
	ErrResetNotRecorded = errors.New("the password was reset, but recording the reset " +
		"failed, so the new password is not shown and open pages may still work; reset it again")
	// ErrChangeNotRecorded means the same for a password that the person chose.
	// Its message is safe to return. The wrapped error is not.
	ErrChangeNotRecorded = errors.New("the password changed, but recording the change failed, " +
		"so open pages may still work; change it again")
)

// ActionLocalAccountCreated is the audit action for a new local account,
// created on the Users page or by ilune-server create-account.
const ActionLocalAccountCreated = "user.local_account_created"

// LocalAccounts manages the local accounts in the bundled sign-in provider.
// dexadmin.Client implements it.
type LocalAccounts interface {
	Create(ctx context.Context, email, username string) (userID, password string, err error)
	ResetPassword(ctx context.Context, userID string) (string, error)
	Lock(ctx context.Context, userID string) error
	ResetMFA(ctx context.Context, userID string) error
	Delete(ctx context.Context, userID string) error
	VerifyPassword(ctx context.Context, userID, password string) (bool, error)
	SetPassword(ctx context.Context, userID, password string) error
}

// IsLocalAccount reports whether identity is a local account in the bundled
// sign-in provider.
func (s *Service) IsLocalAccount(identity Identity) bool {
	_, err := s.localUserID(identity)
	return err == nil
}

func (s *Service) localUserID(identity Identity) (string, error) {
	if s.Accounts == nil {
		return "", ErrLocalAccountsOff
	}
	userID, ok := dexadmin.UserID(identity.Subject)
	if identity.Issuer != s.AccountsIssuer || !ok {
		return "", ErrNotLocalAccount
	}
	return userID, nil
}

// CreateLocalAccount creates a local account and grants it role, unless role is
// RoleNone. It returns the new person and their password. Ilune does not store
// the password.
func (s *Service) CreateLocalAccount(
	ctx context.Context, p Principal, email, username string, role Role,
) (Identity, string, error) {
	if s.Accounts == nil {
		return Identity{}, "", ErrLocalAccountsOff
	}
	userID, password, err := s.Accounts.Create(ctx, email, username)
	if err != nil {
		return Identity{}, "", err
	}
	identity := Identity{
		Issuer: s.AccountsIssuer, Subject: dexadmin.Subject(userID), Name: username,
	}
	err = s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		err := q.AddUser(ctx, db.AddUserParams{
			WorkspaceID: p.Workspace, Issuer: identity.Issuer, Subject: identity.Subject,
			Name: username,
		})
		if err != nil {
			return err
		}
		if role != RoleNone {
			if err := writeRole(ctx, q, p, roleChange{identity: identity, next: role}); err != nil {
				return err
			}
		}
		return Record(ctx, q, p, Event{
			Action: ActionLocalAccountCreated, Target: identity.Issuer + "#" + identity.Subject,
			Outcome: OutcomeSucceeded, Detail: map[string]any{"email": email, "role": role},
		})
	})
	if err != nil {
		// If Ilune cannot record the account, delete it, or nobody could see or
		// manage it. Do this even if the caller has disconnected.
		cleanup, cancel := detached(ctx)
		defer cancel()
		return Identity{}, "", errors.Join(fmt.Errorf("record the local account: %w", err),
			s.Accounts.Delete(cleanup, userID))
	}
	return identity, password, nil
}

// ResetLocalPassword sets and returns a new password for a local account. This
// also enables a disabled account, and refuses the ID tokens issued before. Once
// it starts, it finishes even if the caller disconnects, because Dex can change
// the password and never reply.
func (s *Service) ResetLocalPassword(
	ctx context.Context, p Principal, identity Identity,
) (string, error) {
	userID, err := s.localUserID(identity)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	reset, cancelReset := detached(ctx)
	defer cancelReset()
	password, err := s.Accounts.ResetPassword(reset, userID)
	if err != nil {
		return "", err
	}
	if err := s.recordPasswordReset(ctx, p, identity); err != nil {
		return "", fmt.Errorf("%w: %w", ErrResetNotRecorded, err)
	}
	return password, nil
}

// recordPasswordReset enables the account and records the reset. It runs even
// if the caller has disconnected.
func (s *Service) recordPasswordReset(ctx context.Context, p Principal, identity Identity) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		err := q.SetDisabled(ctx, db.SetDisabledParams{
			Issuer: identity.Issuer, Subject: identity.Subject,
		})
		if err != nil {
			return err
		}
		// This runs after Dex ended the sessions and took the new password, so a
		// token issued in between is refused too.
		if err := markPasswordChanged(ctx, q, identity); err != nil {
			return err
		}
		return Record(ctx, q, p, Event{
			Action: "user.password_reset", Target: identity.Issuer + "#" + identity.Subject,
			Outcome: OutcomeSucceeded,
		})
	})
}

// markPasswordChanged stores that the person's password changed just now, so
// that Ilune refuses their earlier ID tokens.
func markPasswordChanged(ctx context.Context, q *db.Queries, identity Identity) error {
	return q.SetPasswordChanged(ctx, db.SetPasswordChangedParams{
		ChangedAt: time.Now(), Issuer: identity.Issuer, Subject: identity.Subject,
	})
}

// ResetLocalMFA removes a local account's one-time code, for when a device is
// lost. Once it starts, it finishes even if the caller disconnects, because Dex
// can apply the reset and never reply. For the same reason, a failed call is
// still recorded as a failed attempt.
func (s *Service) ResetLocalMFA(ctx context.Context, p Principal, identity Identity) error {
	userID, err := s.localUserID(identity)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	reset, cancelReset := detached(ctx)
	defer cancelReset()
	event := Event{
		Action: "user.mfa_reset", Target: identity.Issuer + "#" + identity.Subject,
		Outcome: OutcomeSucceeded,
	}
	resetErr := s.Accounts.ResetMFA(reset, userID)
	if resetErr != nil {
		event.Outcome = OutcomeFailed
	}
	return errors.Join(resetErr, s.Audit(ctx, p, event))
}

// DisableLocalAccount removes the account's role, which revokes its tokens, and
// marks it disabled. Then it locks the password and ends the account's
// sessions. Dex cannot disable an account, and a password reset enables it
// again.
func (s *Service) DisableLocalAccount(ctx context.Context, p Principal, identity Identity) error {
	if identity.Issuer == p.Issuer && identity.Subject == p.Subject {
		return ErrOwnAccount
	}
	userID, err := s.localUserID(identity)
	if err != nil {
		return err
	}
	err = s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if err := removeAccess(ctx, q, p, identity); err != nil {
			return err
		}
		err := q.SetDisabled(ctx, db.SetDisabledParams{
			DisabledAt: pgtype.Timestamptz{Time: time.Now(), Valid: true},
			Issuer:     identity.Issuer, Subject: identity.Subject,
		})
		if err != nil {
			return err
		}
		return Record(ctx, q, p, Event{
			Action: "user.disabled", Target: identity.Issuer + "#" + identity.Subject,
			Outcome: OutcomeSucceeded,
		})
	})
	if err != nil {
		return err
	}
	// Ilune already shows the account as disabled, so lock the password even if
	// the caller has disconnected.
	lock, cancel := detached(ctx)
	defer cancel()
	if err := s.Accounts.Lock(lock, userID); err != nil {
		return errors.Join(err, s.Audit(lock, p, lockFailed(identity, err)))
	}
	return nil
}

// lockFailed records in the audit log that Dex did not fully disable an
// account. password_locked and sessions_ended are false if the error does not
// show that the step succeeded.
func lockFailed(identity Identity, err error) Event {
	return Event{
		Action: "user.locked", Target: identity.Issuer + "#" + identity.Subject,
		Outcome: OutcomeFailed, Detail: map[string]any{
			"password_locked": errors.Is(err, dexadmin.ErrLockSessionsKept),
			"sessions_ended":  errors.Is(err, dexadmin.ErrLockPasswordKept),
		},
	}
}

// DeleteUser removes a person, their role and their tokens, and deletes their
// local account if they have one. A person from another provider who signs in
// again is pending.
func (s *Service) DeleteUser(ctx context.Context, p Principal, identity Identity) error {
	if identity.Issuer == p.Issuer && identity.Subject == p.Subject {
		return ErrOwnAccount
	}
	userID, localErr := s.localUserID(identity)
	local := localErr == nil
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		return deleteRecord(ctx, q, p, identity, local)
	})
	if err != nil || !local {
		return err
	}
	// The person is already removed from Ilune, so delete the account even if
	// the caller has disconnected.
	remove, cancel := detached(ctx)
	defer cancel()
	return s.Accounts.Delete(remove, userID)
}

// deleteRecord removes a person's access and record. A local account that Ilune
// has no record of is not an error, so that it can still be deleted from Dex.
func deleteRecord(
	ctx context.Context, q *db.Queries, p Principal, identity Identity, local bool,
) error {
	if err := removeAccess(ctx, q, p, identity); err != nil {
		return err
	}
	rows, err := q.DeleteUser(ctx, db.DeleteUserParams{
		Issuer: identity.Issuer, Subject: identity.Subject,
	})
	if err != nil {
		return err
	}
	if rows == 0 && !local {
		return ErrNotFound
	}
	return Record(ctx, q, p, Event{
		Action: "user.deleted", Target: identity.Issuer + "#" + identity.Subject,
		Outcome: OutcomeSucceeded, Detail: map[string]any{"local_account": local},
	})
}

// removeAccess removes a person's role and revokes all their tokens. It refuses
// to remove the last administrator.
func removeAccess(ctx context.Context, q *db.Queries, p Principal, identity Identity) error {
	previous, err := lockedRole(ctx, q, identity)
	if err != nil {
		return err
	}
	change := roleChange{identity: identity, previous: previous}
	if previous != RoleNone {
		if err := writeRole(ctx, q, p, change); err != nil {
			return err
		}
	}
	revoked, err := revokeTokensAbove(ctx, q, p, db.RevokeTokensAboveParams{
		CreatorIssuer: identity.Issuer, CreatorSubject: identity.Subject,
	})
	if err != nil {
		return fmt.Errorf("revoke the person's tokens: %w", err)
	}
	if previous == RoleNone {
		return nil
	}
	return Record(ctx, q, p, change.event(revoked))
}

// dexFollowUpTimeout limits work that continues after a caller disconnects,
// mostly calls to Dex.
const dexFollowUpTimeout = 30 * time.Second

// detached returns a context that is not cancelled when the caller disconnects,
// with its own time limit. Use it for work that must finish once it has
// started.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), dexFollowUpTimeout)
}
