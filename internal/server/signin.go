package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/signin"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Sign-in providers cannot be changed here if Ilune uses another identity
// provider.
var errSignInUnmanaged = conflictError{message: "sign-in is managed outside Ilune: " +
	"this control plane trusts an identity provider directly, without the bundled Dex"}

// ListSignInProviders implements apiserver.StrictServerInterface.
func (h *handlers) ListSignInProviders(
	ctx context.Context, _ apiserver.ListSignInProvidersRequestObject,
) (apiserver.ListSignInProvidersResponseObject, error) {
	if h.signIn == nil {
		return apiserver.ListSignInProviders200JSONResponse{
			Managed: false, Providers: []apiserver.SignInProvider{},
		}, nil
	}
	providers, err := h.signIn.List(ctx)
	if err != nil {
		return nil, err
	}
	people, err := h.signInPeople(ctx)
	if err != nil {
		return nil, err
	}
	redirect := h.signIn.RedirectURI()
	totpRequired := h.requireTOTP
	answer := apiserver.ListSignInProviders200JSONResponse{
		Managed: true, RedirectUri: &redirect, TotpRequired: &totpRequired,
		Providers: make([]apiserver.SignInProvider, 0, len(providers)),
	}
	for _, provider := range providers {
		item := toSignInProvider(provider)
		item.People = people[provider.ID]
		if h.signIn.CallbackStale(provider) {
			item.StaleRedirectUri = &provider.Callback
		}
		answer.Providers = append(answer.Providers, item)
	}
	return answer, nil
}

// Counts users per provider, from their Dex subjects.
func (h *handlers) signInPeople(ctx context.Context) (map[string]int, error) {
	var subjects []string
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		subjects, err = q.UserSubjects(ctx, h.signIn.Issuer)
		return err
	})
	if err != nil {
		return nil, err
	}
	people := map[string]int{}
	for _, subject := range subjects {
		if connector, ok := dexadmin.ConnectorOf(subject); ok {
			people[connector]++
		}
	}
	return people, nil
}

// CreateSignInProvider implements apiserver.StrictServerInterface.
func (h *handlers) CreateSignInProvider(
	ctx context.Context, request apiserver.CreateSignInProviderRequestObject,
) (apiserver.CreateSignInProviderResponseObject, error) {
	if h.signIn == nil {
		return nil, errSignInUnmanaged
	}
	if request.Body == nil {
		return nil, badRequestError{message: "a sign-in provider's settings are required"}
	}
	provider, err := h.signIn.Create(ctx, toSignInSettings(*request.Body))
	if err != nil {
		return nil, signInError(err)
	}
	h.signInNames.forget(ctx)
	h.auditSignIn(ctx, "signin.provider.created", provider, map[string]any{})
	return apiserver.CreateSignInProvider201JSONResponse(toSignInProvider(provider)), nil
}

// UpdateSignInProvider implements apiserver.StrictServerInterface.
func (h *handlers) UpdateSignInProvider(
	ctx context.Context, request apiserver.UpdateSignInProviderRequestObject,
) (apiserver.UpdateSignInProviderResponseObject, error) {
	if h.signIn == nil {
		return nil, errSignInUnmanaged
	}
	if request.Body == nil {
		return nil, badRequestError{message: "a sign-in provider's settings are required"}
	}
	// Count first, because after Dex has made the change, the request must not
	// fail.
	people, err := h.signInPeople(ctx)
	if err != nil {
		return nil, fmt.Errorf("count the people of sign-in provider %s: %w", request.Id, err)
	}
	settings := toSignInSettings(*request.Body)
	provider, err := h.signIn.Update(ctx, request.Id, settings)
	if err != nil {
		return nil, signInError(err)
	}
	h.signInNames.forget(ctx)
	h.auditSignIn(ctx, "signin.provider.updated", provider, map[string]any{
		"secret_replaced": settings.ClientSecret != "",
	})
	item := toSignInProvider(provider)
	item.People = people[provider.ID]
	return apiserver.UpdateSignInProvider200JSONResponse(item), nil
}

// DeleteSignInProvider implements apiserver.StrictServerInterface.
func (h *handlers) DeleteSignInProvider(
	ctx context.Context, request apiserver.DeleteSignInProviderRequestObject,
) (apiserver.DeleteSignInProviderResponseObject, error) {
	if h.signIn == nil {
		return nil, errSignInUnmanaged
	}
	err := h.signIn.Delete(ctx, request.Id)
	sessionsEnded := !errors.Is(err, dexadmin.ErrSessionsKept)
	if !sessionsEnded {
		// The provider is removed, which was the goal. Log that its sessions
		// last until they expire.
		h.logger.Error("end the sessions of a deleted sign-in provider", "provider", request.Id,
			"error", err)
		err = nil
	}
	if err != nil {
		return nil, signInError(err)
	}
	h.signInNames.forget(ctx)
	h.auditSignIn(ctx, "signin.provider.deleted", signin.Provider{ID: request.Id},
		map[string]any{"sessions_ended": sessionsEnded})
	return apiserver.DeleteSignInProvider204Response{}, nil
}

// auditSignIn records a change to a sign-in provider, never its secret. The
// change is already made, so a failure here is only logged.
func (h *handlers) auditSignIn(
	ctx context.Context, action string, provider signin.Provider, detail map[string]any,
) {
	if provider.Type != "" {
		detail["type"], detail["name"] = provider.Type, provider.Name
	}
	p := principalFrom(ctx)
	event := access.Event{
		Action: action, Target: provider.ID, Outcome: access.OutcomeSucceeded, Detail: detail,
	}
	if err := h.access.Audit(ctx, p, event); err != nil {
		h.logger.Error("record a sign-in provider change in the audit log",
			"provider", provider.ID, "error", err)
	}
}

func signInError(err error) error {
	switch {
	case errors.Is(err, signin.ErrInvalid):
		return badRequestError{message: err.Error()}
	case errors.Is(err, signin.ErrNotFound):
		return access.ErrNotFound
	case errors.Is(err, signin.ErrReadOnly), errors.Is(err, dexadmin.ErrConnectorExists):
		return conflictError{message: err.Error()}
	}
	return err
}

func toSignInSettings(body apiserver.SignInProviderSettings) signin.Settings {
	settings := signin.Settings{
		Type: signin.Type(body.Type), Name: body.Name, ClientID: body.ClientId,
	}
	if body.ClientSecret != nil {
		settings.ClientSecret = *body.ClientSecret
	}
	if body.TenantId != nil {
		settings.TenantID = *body.TenantId
	}
	if body.HostedDomains != nil {
		settings.HostedDomains = *body.HostedDomains
	}
	if body.Orgs != nil {
		settings.Orgs = *body.Orgs
	}
	if body.Issuer != nil {
		settings.Issuer = *body.Issuer
	}
	return settings
}

// The API type has no field for the secret, so it cannot be returned.
func toSignInProvider(p signin.Provider) apiserver.SignInProvider {
	item := apiserver.SignInProvider{
		Id: p.ID, Type: apiserver.SignInProviderType(p.Type), Name: p.Name, ReadOnly: p.ReadOnly,
		ClientId: optional(p.ClientID), TenantId: optional(p.TenantID),
		Issuer: optional(p.Issuer),
	}
	if !p.ReadOnly {
		hasSecret := p.HasSecret
		item.HasSecret = &hasSecret
	}
	if len(p.HostedDomains) > 0 {
		item.HostedDomains = &p.HostedDomains
	}
	if len(p.Orgs) > 0 {
		item.Orgs = &p.Orgs
	}
	return item
}
