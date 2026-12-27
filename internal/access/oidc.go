package access

import (
	"context"
	"fmt"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDCVerifier checks tokens signed by the configured OIDC provider.
type OIDCVerifier struct {
	verifier *oidc.IDTokenVerifier
}

// OIDCConfig holds the settings for NewOIDCVerifier.
type OIDCConfig struct {
	// Issuer is the provider's issuer URL. Tokens must come from it.
	Issuer string
	// Audience is the client ID that tokens must be issued to.
	Audience string
	// KeysURL is where to get the signing keys. If it is empty, the keys are
	// discovered from the issuer. Set it if Ilune reaches the provider at a
	// different address than browsers do.
	KeysURL string
}

// NewOIDCVerifier creates a verifier. If KeysURL is empty, it contacts the
// issuer to find the keys.
func NewOIDCVerifier(ctx context.Context, config OIDCConfig) (*OIDCVerifier, error) {
	settings := &oidc.Config{ClientID: config.Audience}
	if config.KeysURL != "" {
		keys := oidc.NewRemoteKeySet(ctx, config.KeysURL)
		return &OIDCVerifier{verifier: oidc.NewVerifier(config.Issuer, keys, settings)}, nil
	}
	provider, err := oidc.NewProvider(ctx, config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover the OIDC provider %s: %w", config.Issuer, err)
	}
	return &OIDCVerifier{verifier: provider.Verifier(settings)}, nil
}

// Verify implements Verifier. It checks the signature, issuer, audience and expiry.
func (v *OIDCVerifier) Verify(ctx context.Context, raw string) (Identity, error) {
	token, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, err
	}
	var claims struct {
		Name              string `json:"name"`
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := token.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("read token claims: %w", err)
	}
	name := claims.Name
	for _, candidate := range []string{claims.Email, claims.PreferredUsername} {
		if name == "" {
			name = candidate
		}
	}
	return Identity{
		Issuer: token.Issuer, Subject: token.Subject, Name: name, IssuedAt: token.IssuedAt,
	}, nil
}
