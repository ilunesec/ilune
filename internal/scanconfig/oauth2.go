package scanconfig

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodOAuth2 gets a token from an OAuth 2.0 token endpoint and sends it
// as a bearer token. It is for sources such as Delinea Secret Server.
const AuthMethodOAuth2 = "oauth2"

// Credential types for OAuth 2.0. The secret comes from the environment
// variable named in secret_env.
//
//nolint:gosec // G101: credential type names, not credentials.
const (
	// TypeOAuth2ClientCredentials uses the client credentials grant.
	TypeOAuth2ClientCredentials = "oauth2_client_credentials"
	// TypeOAuth2Password uses the resource owner password grant. Some sources
	// still need it, such as Secret Server with an application account.
	TypeOAuth2Password = "oauth2_password"
)

type oauth2Settings struct {
	TokenURL  string `yaml:"token_url"`
	ClientID  string `yaml:"client_id"`
	Username  string `yaml:"username"`
	SecretEnv string `yaml:"secret_env"`
	Scope     string `yaml:"scope"`
}

var oauth2Types = map[string]credentialType{
	TypeOAuth2ClientCredentials: {
		authMethod: AuthMethodOAuth2, parse: oauth2Parser("client_id"),
		settings: oauth2Fields("client_id"),
	},
	TypeOAuth2Password: {
		authMethod: AuthMethodOAuth2, parse: oauth2Parser("username"),
		settings: oauth2Fields("username"),
	},
}

// oauth2Fields declares a type's settings. identity is the setting that names
// the account: client_id or username.
func oauth2Fields(identity string) []field {
	return []field{
		{name: "token_url", required: true},
		{name: identity, required: true},
		{name: "secret_env", required: true},
		{name: "scope"},
	}
}

func oauth2Parser(identity string) func(Credential) (buildSigner, error) {
	return func(c Credential) (buildSigner, error) {
		settings, err := decodeSettings[oauth2Settings](c)
		if err != nil {
			return nil, err
		}
		if err := checkTokenURL(settings.TokenURL); err != nil {
			return nil, fmt.Errorf("%s token_url %w", c.Type, err)
		}
		return func(p Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
			secret, err := fromEnvironment(settings.SecretEnv)
			if err != nil {
				return nil, err
			}
			return &oauth2Signer{
				client: loginClient(p, base), fetch: oauth2Fetch(identity, settings, secret),
				tokenHost: hostOf(settings.TokenURL),
			}, nil
		}, nil
	}
}

// oauth2Fetch returns a function that gets a new token. identity decides which
// grant it uses.
func oauth2Fetch(
	identity string, settings oauth2Settings, secret string,
) func(context.Context) (*oauth2.Token, error) {
	var scopes []string
	if settings.Scope != "" {
		scopes = []string{settings.Scope}
	}
	if identity == "client_id" {
		config := clientcredentials.Config{
			ClientID: settings.ClientID, ClientSecret: secret, TokenURL: settings.TokenURL,
			Scopes: scopes,
		}
		return config.Token
	}
	config := oauth2.Config{
		Endpoint: oauth2.Endpoint{TokenURL: settings.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
		Scopes:   scopes,
	}
	return func(ctx context.Context) (*oauth2.Token, error) {
		token, err := config.PasswordCredentialsToken(ctx, settings.Username, secret)
		if err != nil {
			return nil, fmt.Errorf("OAuth 2.0 password sign-in for %s: %w", settings.Username, err)
		}
		return token, nil
	}
}

// oauth2Signer adds the token to each request. It keeps the token in memory,
// and gets a new one when the token is about to expire.
type oauth2Signer struct {
	client    *http.Client
	fetch     func(context.Context) (*oauth2.Token, error)
	tokenHost string

	mu    sync.Mutex
	token *oauth2.Token
}

func (o *oauth2Signer) Sign(request *http.Request) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.token.Valid() {
		ctx := context.WithValue(request.Context(), oauth2.HTTPClient, o.client)
		token, err := o.fetch(ctx)
		if err != nil {
			return o.signInError(request, fmt.Errorf("get OAuth 2.0 token: %w", err))
		}
		o.token = token
	}
	request.Header.Set("Authorization", "Bearer "+o.token.AccessToken)
	return nil
}

// signInError marks a refusal, wherever the token endpoint is, so that a wrong
// password is sent once. It also marks err as a sign-in failure if the token endpoint is not on
// the source's host. A failure there does not mean that the source is
// unreachable. If they share a host it can mean that, so err stays as it is.
func (o *oauth2Signer) signInError(request *http.Request, err error) error {
	err = markRefused(endpointRefused(err), err)
	if o.tokenHost == request.URL.Hostname() {
		return err
	}
	return &fetch.SignInError{Err: err}
}

// hostOf returns a URL's host. checkTokenURL has already accepted the URL, so
// parsing it does not fail.
func hostOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// tokenURLHost returns the host in an oauth2 credential's token_url. It returns
// "" for any other credential type, and for a token_url that checkTokenURL
// refuses.
func tokenURLHost(c Credential) string {
	if _, ok := oauth2Types[c.Type]; !ok {
		return ""
	}
	settings, err := decodeSettings[oauth2Settings](c)
	if err != nil || checkTokenURL(settings.TokenURL) != nil {
		return ""
	}
	return hostOf(settings.TokenURL)
}

// checkTokenURL refuses a token endpoint that contains an @, does not use https
// or has no host. Errors show the address only through fetch.Quoted, because it
// could hold a password.
func checkTokenURL(value string) error {
	if err := fetch.NoUserInfo("", value); err != nil {
		return err
	}
	endpoint, err := url.Parse(value)
	switch {
	case err != nil:
		return fmt.Errorf("%s is not a URL such as https://idp.example.com/oauth2/token",
			fetch.Quoted(value))
	case endpoint.Scheme != "https" || endpoint.Hostname() == "":
		return fmt.Errorf("%s is not an https URL such as https://idp.example.com/oauth2/token",
			fetch.Quoted(value))
	}
	return nil
}
