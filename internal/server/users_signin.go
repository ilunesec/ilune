package server

import (
	"context"
	"slices"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

// mfaEnrolments returns which local accounts have a one-time code, in one call.
type mfaEnrolments interface {
	MFAEnrolments(ctx context.Context) (map[string]time.Time, error)
}

// The user list waits this long for Dex, then leaves out the one-time code
// details.
const enrolmentTimeout = 2 * time.Second

// mfaEnrolled returns which local accounts have a one-time code. It returns
// false if Ilune cannot tell. Dex is not called if no local account is listed.
func (h *handlers) mfaEnrolled(
	ctx context.Context, rows []db.ListUsersRow,
) (map[string]time.Time, bool) {
	accounts, ok := h.access.Accounts.(mfaEnrolments)
	if !ok || !slices.ContainsFunc(rows, func(row db.ListUsersRow) bool {
		return h.access.IsLocalAccount(access.Identity{Issuer: row.Issuer, Subject: row.Subject})
	}) {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, enrolmentTimeout)
	defer cancel()
	enrolled, err := accounts.MFAEnrolments(ctx)
	if err != nil {
		h.logger.Warn("read the one-time code enrolments for the user list", "error", err)
		return nil, false
	}
	return enrolled, true
}

// userSignIn holds the one-time code status of local accounts. known is false
// if Dex could not say.
type userSignIn struct {
	enrolled map[string]time.Time
	known    bool
}

func (h *handlers) addSignIn(
	ctx context.Context, user *apiserver.User, row db.ListUsersRow, signIn userSignIn,
) {
	identity := access.Identity{Issuer: row.Issuer, Subject: row.Subject}
	user.Local = h.access.IsLocalAccount(identity)
	if row.DisabledBy != "" {
		user.DisabledBy = &struct {
			Actor string  `json:"actor"`
			Name  *string `json:"name,omitempty"`
		}{Actor: row.DisabledBy, Name: optional(row.DisabledByName)}
	}
	if !user.Local {
		user.SignInProvider = h.signInProviderOf(ctx, access.Principal{
			Kind: access.KindUser, Issuer: row.Issuer, Subject: row.Subject,
		})
		return
	}
	if !signIn.known {
		return
	}
	userID, _ := dexadmin.UserID(row.Subject)
	at, enrolled := signIn.enrolled[userID]
	user.MfaEnrolled = &enrolled
	user.MfaEnrolledAt = timePointer(at, enrolled && !at.IsZero())
}
