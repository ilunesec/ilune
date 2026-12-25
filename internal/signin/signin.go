// Package signin manages sign-in providers, which are connectors in the bundled
// Dex.
//
// Ilune builds each connector's configuration from a few settings and passes
// nothing else on. Dex only checks that the configuration is JSON. Some Dex
// settings read files on its disk or change where it sends requests.
//
// A provider's client secret is sent to Dex. It is read back only to keep it
// when the provider is edited. Ilune never stores, logs or returns it.
package signin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/internal/dexadmin"
)

// Type is a kind of sign-in provider.
type Type string

// Provider types. Local accounts and providers in Dex's config file cannot be
// changed in Ilune.
const (
	TypeLocal  Type = "local"
	TypeEntra  Type = "entra"
	TypeGoogle Type = "google"
	TypeGitHub Type = "github"
	TypeOIDC   Type = "oidc"
	// TypeOther is a type that Ilune does not manage, such as SAML.
	TypeOther Type = "other"
)

// idPrefix marks connectors that Ilune created. All others are read-only,
// because Dex cannot change connectors from its config file.
const idPrefix = "ilune-"

// Errors that are safe to show to a caller. A message wrapped in ErrInvalid
// never contains the secret.
var (
	ErrInvalid  = errors.New("invalid sign-in provider")
	ErrNotFound = errors.New("no such sign-in provider")
	ErrReadOnly = errors.New("this sign-in method is configured in Dex's own file " +
		"and cannot be changed in Ilune")
)

// Provider is a sign-in provider, without its secret.
type Provider struct {
	ID            string
	Type          Type
	Name          string
	ReadOnly      bool
	ClientID      string
	HasSecret     bool
	TenantID      string
	HostedDomains []string
	Orgs          []string
	Issuer        string
	// Callback is the redirect URI that Dex has for this provider, from the
	// last time it was saved.
	Callback string
}

// Settings are the values for adding or changing a provider. Only the fields
// for its Type may be set.
type Settings struct {
	Type     Type
	Name     string
	ClientID string
	// ClientSecret is never returned. When changing a provider, leave it empty
	// to keep the current one.
	ClientSecret  string
	TenantID      string
	HostedDomains []string
	Orgs          []string
	Issuer        string
}

// Connectors is what Service needs from Dex. dexadmin.Client implements it.
type Connectors interface {
	Connectors(ctx context.Context) ([]dexadmin.Connector, error)
	CreateConnector(ctx context.Context, connector dexadmin.Connector) error
	UpdateConnector(ctx context.Context, connector dexadmin.Connector) error
	DeleteConnector(ctx context.Context, id string) error
}

// Service manages sign-in providers in Dex.
type Service struct {
	Dex Connectors
	// Issuer is Dex's issuer URL. Providers redirect back to it.
	Issuer string
}

// RedirectURI is the address to register with every provider.
func (s *Service) RedirectURI() string {
	return strings.TrimSuffix(s.Issuer, "/") + "/callback"
}

// CallbackStale reports whether Dex has an old redirect URI for a provider that
// Ilune manages, because the issuer changed. Sign-in fails until you register
// the new one with the provider and save the provider in Ilune.
func (s *Service) CallbackStale(p Provider) bool {
	return !p.ReadOnly && p.Callback != s.RedirectURI()
}

// List returns all sign-in methods, including local accounts, sorted by name.
func (s *Service) List(ctx context.Context) ([]Provider, error) {
	connectors, err := s.Dex.Connectors(ctx)
	if err != nil {
		return nil, err
	}
	providers := make([]Provider, 0, len(connectors))
	for _, connector := range connectors {
		provider, _ := fromConnector(connector)
		providers = append(providers, provider)
	}
	slices.SortFunc(providers, func(a, b Provider) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return providers, nil
}

// Create checks the settings and adds a provider with a new ID.
func (s *Service) Create(ctx context.Context, settings Settings) (Provider, error) {
	if err := validate(settings); err != nil {
		return Provider{}, err
	}
	id, err := newID(settings.Type)
	if err != nil {
		return Provider{}, err
	}
	connector, err := toConnector(id, settings, s.RedirectURI())
	if err != nil {
		return Provider{}, err
	}
	if err := s.Dex.CreateConnector(ctx, connector); err != nil {
		return Provider{}, err
	}
	provider, _ := fromConnector(connector)
	return provider, nil
}

// Update changes a provider. Its type cannot change. Without a new secret, the
// current one is kept, but only for the same client ID, issuer and Entra
// tenant. If one of those changes, a new secret is needed, or it could be sent
// to someone else's server.
func (s *Service) Update(ctx context.Context, id string, settings Settings) (Provider, error) {
	existing, secret, err := s.find(ctx, id)
	if err != nil {
		return Provider{}, err
	}
	if settings.Type != existing.Type {
		return Provider{}, fmt.Errorf("%w: a provider's type cannot change; "+
			"add a new provider instead", ErrInvalid)
	}
	if err := keepSecret(&settings, existing, secret); err != nil {
		return Provider{}, err
	}
	if err := validate(settings); err != nil {
		return Provider{}, err
	}
	connector, err := toConnector(id, settings, s.RedirectURI())
	if err != nil {
		return Provider{}, err
	}
	if err := s.Dex.UpdateConnector(ctx, connector); err != nil {
		return Provider{}, notFound(err)
	}
	provider, _ := fromConnector(connector)
	return provider, nil
}

// keepSecret keeps the current secret only for the same client ID, issuer and
// tenant. For Entra, the tenant decides where the secret is sent.
func keepSecret(settings *Settings, existing Provider, secret string) error {
	if settings.ClientSecret != "" || secret == "" {
		return nil
	}
	if settings.Issuer != existing.Issuer || settings.ClientID != existing.ClientID ||
		settings.TenantID != existing.TenantID {
		return fmt.Errorf("%w: changing issuer, tenant_id or client_id needs the "+
			"client_secret again", ErrInvalid)
	}
	settings.ClientSecret = secret
	return nil
}

// Delete removes a provider and ends its sessions. People who signed in through
// it keep their roles.
func (s *Service) Delete(ctx context.Context, id string) error {
	if _, _, err := s.find(ctx, id); err != nil {
		return err
	}
	return notFound(s.Dex.DeleteConnector(ctx, id))
}

// find returns the provider and its secret, if Ilune may change it.
func (s *Service) find(ctx context.Context, id string) (Provider, string, error) {
	connectors, err := s.Dex.Connectors(ctx)
	if err != nil {
		return Provider{}, "", err
	}
	for _, connector := range connectors {
		if connector.ID != id {
			continue
		}
		provider, secret := fromConnector(connector)
		if provider.ReadOnly {
			return Provider{}, "", ErrReadOnly
		}
		return provider, secret, nil
	}
	return Provider{}, "", ErrNotFound
}

func notFound(err error) error {
	if errors.Is(err, dexadmin.ErrConnectorNotFound) {
		return ErrNotFound
	}
	return err
}

// newID returns a new ID such as "ilune-entra-3f9a1c0b". The ID is part of each
// user's subject, so it never changes.
func newID(t Type) (string, error) {
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate a sign-in provider ID: %w", err)
	}
	return idPrefix + string(t) + "-" + hex.EncodeToString(random), nil
}
