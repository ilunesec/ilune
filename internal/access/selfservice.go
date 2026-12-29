package access

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

const (
	// minPasswordLength is the NIST SP 800-63B minimum for a password used
	// without a second factor. Ilune does not require a one-time code by
	// default.
	minPasswordLength = 15
	// maxPasswordBytes is the most that bcrypt reads. Dex uses bcrypt.
	maxPasswordBytes = 72
	// maxNameBytes is the same limit as for the name of a new local account.
	maxNameBytes = 100
	// After maxDenials wrong current passwords or bootstrap tokens within
	// DenialWindow, a person's further attempts are refused. This stops someone
	// with a stolen session from guessing the password, and keeps repeated
	// attempts from filling the audit log.
	maxDenials = 5
	// DenialWindow is how long a wrong one counts towards maxDenials.
	DenialWindow = 15 * time.Minute
	// dexSlotCount is how many password checks can wait on Dex at once. Each
	// holds a database connection.
	dexSlotCount = 2
)

// Audit actions for changes people make to their own account.
const (
	actionRenamed         = "user.renamed"
	actionPasswordChanged = "user.password_changed"
	actionOwnMFAReset     = "user.own_mfa_reset"
)

// Errors about a person's own account that are safe to show to them.
var (
	ErrWrongPassword = errors.New("the current password is not right")
	ErrWeakPassword  = errors.New("the new password must be at least 15 characters and " +
		"at most 72 bytes long")
	ErrBadName         = errors.New("a name must be 1 to 100 bytes, without control characters")
	ErrTooManyAttempts = fmt.Errorf("too many wrong passwords; wrong passwords count for %v, "+
		"so try again later", DenialWindow)
	ErrCheckInProgress = errors.New("another check of this password is running; " +
		"try again in a moment")
	ErrAccountsBusy  = errors.New("other account changes are running; try again in a moment")
	ErrTooManyClaims = fmt.Errorf("too many wrong bootstrap tokens; each one counts for "+
		"%d minutes, so try again later", int(DenialWindow.Minutes()))
	ErrClaimInProgress = errors.New("another claim of yours is being checked; " +
		"try again in a moment")
)

// RenameSelf changes the display name of a person with a local account, and
// returns the stored name. Only Ilune stores it. Sign-in prefers it to the name
// in the ID token, and the username in Dex does not change.
func (s *Service) RenameSelf(ctx context.Context, p Principal, name string) (string, error) {
	if _, err := s.ownLocalAccount(ctx, p); err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxNameBytes || strings.ContainsFunc(name, unicode.IsControl) {
		return "", ErrBadName
	}
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		rows, err := q.SetUserName(ctx, db.SetUserNameParams{
			Name: name, Issuer: p.Issuer, Subject: p.Subject,
		})
		if err == nil && rows == 0 {
			err = ErrNotFound
		}
		if err != nil {
			return err
		}
		return Record(ctx, q, p, Event{
			Action: actionRenamed, Target: p.Issuer + "#" + p.Subject, Outcome: OutcomeSucceeded,
			Detail: map[string]any{"name": name},
		})
	})
	return name, err
}

// ChangeOwnPassword sets a new password for a person with a local account,
// after checking the current one. It ends their sessions.
func (s *Service) ChangeOwnPassword(ctx context.Context, p Principal, current, next string) error {
	userID, err := s.ownLocalAccount(ctx, p)
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(next) < minPasswordLength || len(next) > maxPasswordBytes {
		return ErrWeakPassword
	}
	if err := s.confirmPassword(ctx, p, userID, current, actionPasswordChanged); err != nil {
		return err
	}
	return s.changeAccount(ctx, p, actionPasswordChanged, nil, func(dex context.Context) error {
		return s.Accounts.SetPassword(dex, userID, next)
	})
}

// takeDexSlot reserves a slot for a password check. It fails immediately if
// none is free.
func (s *Service) takeDexSlot() (func(), error) {
	s.dexSlotsOnce.Do(func() { s.dexSlots = make(chan struct{}, dexSlotCount) })
	select {
	case s.dexSlots <- struct{}{}:
		return func() { <-s.dexSlots }, nil
	default:
		return nil, ErrAccountsBusy
	}
}

// ResetOwnMFA removes the one-time code of a person with a local account, after
// checking their password. They set up a new one at the next sign-in.
func (s *Service) ResetOwnMFA(ctx context.Context, p Principal, current string) error {
	userID, err := s.ownLocalAccount(ctx, p)
	if err != nil {
		return err
	}
	if err := s.confirmPassword(ctx, p, userID, current, actionOwnMFAReset); err != nil {
		return err
	}
	return s.changeAccount(ctx, p, actionOwnMFAReset, nil, func(dex context.Context) error {
		return s.Accounts.ResetMFA(dex, userID)
	})
}

// changeAccount makes a change in Dex and records it. Once it starts, both
// finish even if the caller disconnects, because Dex can apply a change and
// never reply.
func (s *Service) changeAccount(
	ctx context.Context, p Principal, action string, detail map[string]any,
	change func(context.Context) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dex, cancel := detached(ctx)
	defer cancel()
	err := change(dex)
	// If Dex changed the password but could not end the sessions, still record
	// the change, then report the error.
	kept := errors.Is(err, dexadmin.ErrPasswordSessionsKept)
	if err != nil && !kept {
		return err
	}
	if kept {
		detail = maps.Clone(detail)
		if detail == nil {
			detail = map[string]any{}
		}
		detail["sessions_ended"] = false
	}
	return errors.Join(err, s.recordChange(dex, p, Event{
		Action: action, Target: p.Issuer + "#" + p.Subject, Outcome: OutcomeSucceeded,
		Detail: detail,
	}))
}

// recordChange records a change that a person made to their own account. For a
// new password it also stores when, in the same transaction.
func (s *Service) recordChange(ctx context.Context, p Principal, event Event) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	newPassword := event.Action == actionPasswordChanged
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if newPassword {
			err := markPasswordChanged(ctx, q, Identity{Issuer: p.Issuer, Subject: p.Subject})
			if err != nil {
				return err
			}
		}
		return Record(ctx, q, p, event)
	})
	if newPassword && err != nil {
		return fmt.Errorf("%w: %w", ErrChangeNotRecorded, err)
	}
	return err
}

// ownLocalAccount returns the signed-in person's local account. API tokens,
// disabled people and people from other providers are refused.
func (s *Service) ownLocalAccount(ctx context.Context, p Principal) (string, error) {
	if p.Kind != KindUser {
		return "", ErrForbidden
	}
	userID, err := s.localUserID(Identity{Issuer: p.Issuer, Subject: p.Subject})
	if err != nil {
		return "", err
	}
	err = s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		user, err := q.FindUser(ctx, db.FindUserParams{Issuer: p.Issuer, Subject: p.Subject})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrForbidden
		case err != nil:
			return fmt.Errorf("check the person's account: %w", err)
		case user.DisabledAt.Valid:
			return ErrForbidden
		}
		return nil
	})
	return userID, err
}

// confirmPassword checks a person's current password. It holds a lock for that
// person while it counts their recent wrong passwords, checks this one and
// records it if wrong. So parallel guesses cannot all get past the limit. Once
// it starts, it finishes even if the caller disconnects, so that every wrong
// password is recorded.
func (s *Service) confirmPassword(
	ctx context.Context, p Principal, userID, password, action string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := s.takeDexSlot()
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := detached(ctx)
	defer cancel()
	wrong := false
	err = s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		var err error
		wrong, err = s.checkPassword(ctx, q, p, userID, password)
		if err != nil || !wrong {
			return err
		}
		// This is saved with the transaction, so the next attempt counts it.
		return Record(ctx, q, p, Event{
			Action: action, Target: p.Issuer + "#" + p.Subject, Outcome: OutcomeDenied,
			Detail: map[string]any{"reason": "wrong current password"},
		})
	})
	if err == nil && wrong {
		err = ErrWrongPassword
	}
	return err
}

// guessLimit limits how often a person can be wrong at these actions.
type guessLimit struct {
	actions []string
	// The errors for a refused attempt: another one by this person is running,
	// or too many recent ones were wrong.
	busy, spent error
}

var passwordGuesses = guessLimit{
	actions: []string{actionPasswordChanged, actionOwnMFAReset},
	busy:    ErrCheckInProgress, spent: ErrTooManyAttempts,
}

// allow locks p's guesses until the transaction ends, so that the next one
// counts a refusal that this transaction records.
func (l guessLimit) allow(ctx context.Context, q *db.Queries, p Principal) error {
	locked, err := q.TryLockGuesses(ctx, p.Actor())
	if err != nil {
		return fmt.Errorf("lock the person's attempts: %w", err)
	}
	if !locked {
		return l.busy
	}
	denials, err := q.CountRecentDenials(ctx, db.CountRecentDenialsParams{
		Actor:         p.Actor(),
		Actions:       l.actions,
		WindowMinutes: int32(DenialWindow / time.Minute),
	})
	if err != nil {
		return fmt.Errorf("count recent refused attempts: %w", err)
	}
	if denials >= maxDenials {
		return l.spent
	}
	return nil
}

// checkPassword reports whether the password is wrong. It refuses if another
// check for the same person is running, or after maxDenials recent wrong
// passwords.
func (s *Service) checkPassword(
	ctx context.Context, q *db.Queries, p Principal, userID, password string,
) (bool, error) {
	if err := passwordGuesses.allow(ctx, q, p); err != nil {
		return false, err
	}
	if password == "" || len(password) > maxPasswordBytes {
		return true, nil
	}
	ok, err := s.Accounts.VerifyPassword(ctx, userID, password)
	return !ok, err
}
