package server

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Limit from the API contract.
const maxPersonName = 200

// ListUsers implements apiserver.StrictServerInterface.
func (h *handlers) ListUsers(
	ctx context.Context, request apiserver.ListUsersRequestObject,
) (apiserver.ListUsersResponseObject, error) {
	limit, err := pageSize(request.Params.Limit, maxPage)
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	var rows []db.ListUsersRow
	err = h.access.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		var err error
		rows, err = q.ListUsers(ctx, int32(limit)) //nolint:gosec // G115: pageSize caps it at maxPage.
		return err
	})
	if err != nil {
		return nil, err
	}
	// Ask Dex after the transaction, so that a slow Dex does not hold a
	// database connection.
	var signIn userSignIn
	signIn.enrolled, signIn.known = h.mfaEnrolled(ctx, rows)
	users := make(apiserver.ListUsers200JSONResponse, 0, len(rows))
	for _, row := range rows {
		user := apiserver.User{
			Issuer: row.Issuer, Subject: row.Subject, Name: row.Name,
			Role:        rolePointer(row.Role),
			GrantedBy:   textPointer(row.GrantedBy),
			GrantedAt:   timePointer(row.GrantedAt.Time, row.GrantedAt.Valid),
			FirstSeenAt: timePointer(row.FirstSeenAt.Time, row.FirstSeenAt.Valid),
			LastSeenAt:  timePointer(row.LastSeenAt.Time, row.LastSeenAt.Valid),
			DisabledAt:  timePointer(row.DisabledAt.Time, row.DisabledAt.Valid),
		}
		h.addSignIn(ctx, &user, row, signIn)
		users = append(users, user)
	}
	return users, nil
}

func rolePointer(role pgtype.Text) *apiserver.Role {
	if !role.Valid {
		return nil
	}
	value := apiserver.Role(role.String)
	return &value
}

func textPointer(text pgtype.Text) *string {
	if !text.Valid {
		return nil
	}
	return &text.String
}

// SetUserRole implements apiserver.StrictServerInterface.
func (h *handlers) SetUserRole(
	ctx context.Context, request apiserver.SetUserRoleRequestObject,
) (apiserver.SetUserRoleResponseObject, error) {
	identity, role, err := roleGrant(request.Body)
	if err != nil {
		return nil, err
	}
	if err := roleChangeError(h.access.SetRole(ctx, principalFrom(ctx), identity, role)); err != nil {
		return nil, err
	}
	return apiserver.SetUserRole204Response{}, nil
}

// RemoveUserRole implements apiserver.StrictServerInterface.
func (h *handlers) RemoveUserRole(
	ctx context.Context, request apiserver.RemoveUserRoleRequestObject,
) (apiserver.RemoveUserRoleResponseObject, error) {
	identity := access.Identity{Issuer: request.Params.Issuer, Subject: request.Params.Subject}
	if err := roleChangeError(h.access.RemoveRole(ctx, principalFrom(ctx), identity)); err != nil {
		return nil, err
	}
	return apiserver.RemoveUserRole204Response{}, nil
}

func roleChangeError(err error) error {
	switch {
	case errors.Is(err, access.ErrOwnRole), errors.Is(err, access.ErrOwnAccount):
		return badRequestError{message: err.Error()}
	case errors.Is(err, access.ErrLastAdministrator), errors.Is(err, access.ErrLocalAccountsOff),
		errors.Is(err, access.ErrNotLocalAccount), errors.Is(err, dexadmin.ErrExists):
		return conflictError{message: firstLine(err)}
	case errors.Is(err, dexadmin.ErrNotFound):
		return access.ErrNotFound
	}
	return err
}

// CreateLocalAccount implements apiserver.StrictServerInterface.
func (h *handlers) CreateLocalAccount(
	ctx context.Context, request apiserver.CreateLocalAccountRequestObject,
) (apiserver.CreateLocalAccountResponseObject, error) {
	body := request.Body
	if body == nil || strings.TrimSpace(body.Username) == "" || len(body.Username) > 100 ||
		len(body.Email) > 254 {
		return nil, badRequestError{
			message: "email and username are required; at most 254 and 100 characters",
		}
	}
	role := access.RoleNone
	if body.Role != nil {
		parsed, err := access.ParseRole(string(*body.Role))
		if err != nil {
			return nil, badRequestError{message: "role must be viewer, operator or administrator"}
		}
		role = parsed
	}
	email := string(body.Email)
	identity, password, err := h.access.CreateLocalAccount(ctx, principalFrom(ctx), email,
		body.Username, role)
	if err != nil {
		return nil, roleChangeError(err)
	}
	return apiserver.CreateLocalAccount201JSONResponse{
		Issuer: identity.Issuer, Subject: identity.Subject, Email: email,
		Username: body.Username, Role: body.Role, Password: password,
	}, nil
}

// ResetLocalPassword implements apiserver.StrictServerInterface.
func (h *handlers) ResetLocalPassword(
	ctx context.Context, request apiserver.ResetLocalPasswordRequestObject,
) (apiserver.ResetLocalPasswordResponseObject, error) {
	identity := access.Identity{Issuer: request.Params.Issuer, Subject: request.Params.Subject}
	password, err := h.access.ResetLocalPassword(ctx, principalFrom(ctx), identity)
	if err != nil {
		return nil, roleChangeError(err)
	}
	return apiserver.ResetLocalPassword200JSONResponse{Password: password}, nil
}

// ResetLocalMfa implements apiserver.StrictServerInterface.
func (h *handlers) ResetLocalMfa(
	ctx context.Context, request apiserver.ResetLocalMfaRequestObject,
) (apiserver.ResetLocalMfaResponseObject, error) {
	identity := access.Identity{Issuer: request.Params.Issuer, Subject: request.Params.Subject}
	if err := h.access.ResetLocalMFA(ctx, principalFrom(ctx), identity); err != nil {
		return nil, roleChangeError(err)
	}
	return apiserver.ResetLocalMfa204Response{}, nil
}

// DisableLocalAccount implements apiserver.StrictServerInterface.
func (h *handlers) DisableLocalAccount(
	ctx context.Context, request apiserver.DisableLocalAccountRequestObject,
) (apiserver.DisableLocalAccountResponseObject, error) {
	identity := access.Identity{Issuer: request.Params.Issuer, Subject: request.Params.Subject}
	if err := h.access.DisableLocalAccount(ctx, principalFrom(ctx), identity); err != nil {
		return nil, roleChangeError(err)
	}
	return apiserver.DisableLocalAccount204Response{}, nil
}

// DeleteUser implements apiserver.StrictServerInterface.
func (h *handlers) DeleteUser(
	ctx context.Context, request apiserver.DeleteUserRequestObject,
) (apiserver.DeleteUserResponseObject, error) {
	identity := access.Identity{Issuer: request.Params.Issuer, Subject: request.Params.Subject}
	if err := h.access.DeleteUser(ctx, principalFrom(ctx), identity); err != nil {
		return nil, roleChangeError(err)
	}
	return apiserver.DeleteUser204Response{}, nil
}

func roleGrant(body *apiserver.RoleGrant) (access.Identity, access.Role, error) {
	if body == nil || body.Issuer == "" || body.Subject == "" {
		return access.Identity{}, "", badRequestError{message: "issuer and subject are required"}
	}
	role, err := access.ParseRole(string(body.Role))
	if err != nil || role == access.RoleNone {
		return access.Identity{}, "", badRequestError{
			message: "role must be viewer, operator or administrator",
		}
	}
	identity := access.Identity{Issuer: body.Issuer, Subject: body.Subject}
	if body.Name != nil {
		if len(*body.Name) > maxPersonName {
			return access.Identity{}, "", badRequestError{
				message: "name must be at most 200 characters",
			}
		}
		identity.Name = *body.Name
	}
	return identity, role, nil
}
