package server

import (
	"context"
	"errors"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/dexadmin"
)

// RenameMe implements apiserver.StrictServerInterface.
func (h *handlers) RenameMe(
	ctx context.Context, request apiserver.RenameMeRequestObject,
) (apiserver.RenameMeResponseObject, error) {
	if request.Body == nil {
		return nil, badRequestError{message: "name is required"}
	}
	p := principalFrom(ctx)
	name, err := h.access.RenameSelf(ctx, p, request.Body.Name)
	if err != nil {
		return nil, selfServiceError(err)
	}
	p.Name = name
	me, err := h.GetMe(context.WithValue(ctx, principalKey{}, p), apiserver.GetMeRequestObject{})
	if err != nil {
		return nil, err
	}
	found, ok := me.(apiserver.GetMe200JSONResponse)
	if !ok {
		return nil, errors.New("read the caller after renaming them")
	}
	return apiserver.RenameMe200JSONResponse(found), nil
}

// ChangeMyPassword implements apiserver.StrictServerInterface.
func (h *handlers) ChangeMyPassword(
	ctx context.Context, request apiserver.ChangeMyPasswordRequestObject,
) (apiserver.ChangeMyPasswordResponseObject, error) {
	if request.Body == nil {
		return nil, badRequestError{message: "current_password and new_password are required"}
	}
	err := h.access.ChangeOwnPassword(ctx, principalFrom(ctx), request.Body.CurrentPassword,
		request.Body.NewPassword)
	if err != nil {
		return nil, selfServiceError(err)
	}
	return apiserver.ChangeMyPassword204Response{}, nil
}

// ResetMyMfa implements apiserver.StrictServerInterface.
func (h *handlers) ResetMyMfa(
	ctx context.Context, request apiserver.ResetMyMfaRequestObject,
) (apiserver.ResetMyMfaResponseObject, error) {
	if request.Body == nil {
		return nil, badRequestError{message: "current_password is required"}
	}
	if err := h.access.ResetOwnMFA(ctx, principalFrom(ctx), request.Body.CurrentPassword); err != nil {
		return nil, selfServiceError(err)
	}
	return apiserver.ResetMyMfa204Response{}, nil
}

// A wrong or weak password or a bad name is a bad request. An account that is
// not local is a conflict.
func selfServiceError(err error) error {
	switch {
	case errors.Is(err, access.ErrWrongPassword), errors.Is(err, access.ErrWeakPassword),
		errors.Is(err, access.ErrBadName):
		return badRequestError{message: firstLine(err)}
	default:
		return roleChangeError(err)
	}
}

// GetMe implements apiserver.StrictServerInterface.
func (h *handlers) GetMe(
	ctx context.Context, _ apiserver.GetMeRequestObject,
) (apiserver.GetMeResponseObject, error) {
	p := principalFrom(ctx)
	me := apiserver.GetMe200JSONResponse{Kind: apiserver.MeKind(p.Kind), Name: p.Name}
	if p.Role != access.RoleNone {
		role := apiserver.Role(p.Role)
		me.Role = &role
	}
	if p.Kind == access.KindUser {
		me.Issuer, me.Subject = &p.Issuer, &p.Subject
		local := h.access.IsLocalAccount(access.Identity{Issuer: p.Issuer, Subject: p.Subject})
		me.Local = &local
		if !local {
			me.SignInProvider = h.signInProviderOf(ctx, p)
		}
	}
	open, err := h.bootstrapOpen(ctx, p)
	if err != nil {
		return nil, err
	}
	if open {
		me.BootstrapOpen = &open
	}
	if p.Kind == access.KindAPIToken {
		scope := apiserver.TokenScope(p.Scope)
		me.Scope = &scope
		if p.Scope == access.ScopeScanner {
			me.ScannerId, me.Sources = &p.ScannerID, &p.Sources
		}
	}
	return me, nil
}

type meSignInProvider = struct {
	Id   string  `json:"id"`
	Name *string `json:"name,omitempty"`
}

// signInProviderOf returns the sign-in provider that the person used, if it is
// one in the bundled Dex. If the names cannot be read, only the name is left
// out, because every page needs /me.
func (h *handlers) signInProviderOf(ctx context.Context, p access.Principal) *meSignInProvider {
	if h.signIn == nil || p.Issuer != h.signIn.Issuer {
		return nil
	}
	id, ok := dexadmin.ConnectorOf(p.Subject)
	if !ok {
		return nil
	}
	provider := &meSignInProvider{Id: id}
	name, ok, err := h.signInNames.name(ctx, h.signIn, id)
	if err != nil && !errors.Is(err, errNoTurn) {
		h.logger.Warn("read the sign-in provider names", "provider", id, "error", err)
	}
	if ok {
		provider.Name = &name
	}
	return provider
}

// bootstrapOpen reports whether the person can claim the bootstrap token. Only
// a pending person can, while there is no administrator.
func (h *handlers) bootstrapOpen(ctx context.Context, p access.Principal) (bool, error) {
	if p.Kind != access.KindUser || p.Role != access.RoleNone {
		return false, nil
	}
	return h.access.BootstrapOpen(ctx, p.Workspace)
}
