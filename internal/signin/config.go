package signin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ilunesec/ilune/internal/dexadmin"
)

// The Dex connector type for each provider type.
var dexTypes = map[Type]string{
	TypeEntra: "microsoft", TypeGoogle: "google", TypeGitHub: "github", TypeOIDC: "oidc",
}

// These are the only settings that Ilune writes. It leaves out settings that
// name files on Dex's disk (clientAssertion, rootCAs), change where Dex sends
// requests (apiURL) or turn off TLS checks (insecureSkipVerify).
type (
	microsoftConfig struct {
		ClientID     string `json:"clientID"`
		ClientSecret string `json:"clientSecret"`
		RedirectURI  string `json:"redirectURI"`
		Tenant       string `json:"tenant"`
	}
	googleConfig struct {
		ClientID      string   `json:"clientID"`
		ClientSecret  string   `json:"clientSecret"`
		RedirectURI   string   `json:"redirectURI"`
		HostedDomains []string `json:"hostedDomains"`
	}
	githubConfig struct {
		ClientID     string      `json:"clientID"`
		ClientSecret string      `json:"clientSecret"`
		RedirectURI  string      `json:"redirectURI"`
		Orgs         []githubOrg `json:"orgs"`
	}
	githubOrg struct {
		Name string `json:"name"`
	}
	oidcConfig struct {
		Issuer       string `json:"issuer"`
		ClientID     string `json:"clientID"`
		ClientSecret string `json:"clientSecret,omitempty"`
		RedirectURI  string `json:"redirectURI"`
		// A public client has no secret, so the client ID goes in the request
		// body. Dex then relies on PKCE, which it uses if the provider offers
		// it.
		BasicAuthUnsupported bool `json:"basicAuthUnsupported,omitempty"`
	}
)

func toConnector(id string, s Settings, redirect string) (dexadmin.Connector, error) {
	var config any
	switch s.Type {
	case TypeEntra:
		config = microsoftConfig{s.ClientID, s.ClientSecret, redirect, s.TenantID}
	case TypeGoogle:
		config = googleConfig{s.ClientID, s.ClientSecret, redirect, s.HostedDomains}
	case TypeGitHub:
		orgs := make([]githubOrg, len(s.Orgs))
		for i, name := range s.Orgs {
			orgs[i] = githubOrg{Name: name}
		}
		config = githubConfig{s.ClientID, s.ClientSecret, redirect, orgs}
	case TypeOIDC:
		config = oidcConfig{
			Issuer: s.Issuer, ClientID: s.ClientID, ClientSecret: s.ClientSecret,
			RedirectURI: redirect, BasicAuthUnsupported: s.ClientSecret == "",
		}
	case TypeLocal, TypeOther:
		return dexadmin.Connector{}, fmt.Errorf("%w: type %q cannot be added", ErrInvalid, s.Type)
	}
	data, err := json.Marshal(config)
	if err != nil {
		return dexadmin.Connector{}, fmt.Errorf("encode the %s provider's settings: %w", s.Type, err)
	}
	return dexadmin.Connector{ID: id, Type: dexTypes[s.Type], Name: s.Name, Config: data}, nil
}

// fromConnector turns a Dex connector into a Provider, and returns its secret
// separately so that an edit can keep it. A connector that Ilune did not create,
// or that has settings Ilune does not write, is read-only.
func fromConnector(c dexadmin.Connector) (Provider, string) {
	provider := Provider{ID: c.ID, Name: c.Name, Type: TypeOther, ReadOnly: true}
	if c.Type == "local" {
		provider.Type = TypeLocal
		return provider, ""
	}
	if !strings.HasPrefix(c.ID, idPrefix) {
		return provider, ""
	}
	parsed, secret, ok := parseConfig(c.Type, c.Config)
	if !ok {
		return provider, ""
	}
	parsed.ID, parsed.Name = c.ID, c.Name
	return parsed, secret
}

func parseConfig(dexType string, data []byte) (Provider, string, bool) {
	switch dexType {
	case dexTypes[TypeEntra]:
		var c microsoftConfig
		ok := strictDecode(data, &c)
		return Provider{
			Type: TypeEntra, ClientID: c.ClientID, TenantID: c.Tenant, Callback: c.RedirectURI,
			HasSecret: c.ClientSecret != "",
		}, c.ClientSecret, ok
	case dexTypes[TypeGoogle]:
		var c googleConfig
		ok := strictDecode(data, &c)
		return Provider{
			Type: TypeGoogle, ClientID: c.ClientID, HostedDomains: c.HostedDomains,
			Callback: c.RedirectURI, HasSecret: c.ClientSecret != "",
		}, c.ClientSecret, ok
	case dexTypes[TypeGitHub]:
		var c githubConfig
		ok := strictDecode(data, &c)
		orgs := make([]string, len(c.Orgs))
		for i, org := range c.Orgs {
			orgs[i] = org.Name
		}
		return Provider{
			Type: TypeGitHub, ClientID: c.ClientID, Orgs: orgs, Callback: c.RedirectURI,
			HasSecret: c.ClientSecret != "",
		}, c.ClientSecret, ok
	case dexTypes[TypeOIDC]:
		var c oidcConfig
		ok := strictDecode(data, &c)
		return Provider{
			Type: TypeOIDC, ClientID: c.ClientID, Issuer: c.Issuer, Callback: c.RedirectURI,
			HasSecret: c.ClientSecret != "",
		}, c.ClientSecret, ok
	}
	return Provider{}, "", false
}

// strictDecode reports whether data has no unknown fields.
func strictDecode(data []byte, into any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into) == nil
}
