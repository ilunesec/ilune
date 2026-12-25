package scanconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodConjur signs in to CyberArk Conjur and sends its access token.
const AuthMethodConjur = "conjur"

// Credential types for signing in to Conjur.
//
//nolint:gosec // G101: credential type names, not credentials.
const (
	// TypeConjurAPIKey signs in as a host or user with its API key. The key
	// comes from the environment variable named in secret_env.
	TypeConjurAPIKey = "conjur_api_key"
	// TypeConjurJWT signs in with a JWT, such as a CI job or Kubernetes
	// workload token. It uses the authn-jwt authenticator named in service_id.
	// The JWT comes from a file or an environment variable.
	TypeConjurJWT = "conjur_jwt"
)

const (
	// conjurTokenLifetime is how long Ilune uses a Conjur token. It is shorter
	// than the eight minutes that a token lasts.
	conjurTokenLifetime  = 6 * time.Minute
	maxConjurToken       = 64 << 10
	settingConjurURL     = "url"
	settingConjurAccount = "account"
)

type conjurAPIKeySettings struct {
	Login     string `yaml:"login"`
	SecretEnv string `yaml:"secret_env"`
}

type conjurJWTSettings struct {
	ServiceID string      `yaml:"service_id"`
	Token     issuedToken `yaml:",inline"`
}

var conjurTypes = map[string]credentialType{
	TypeConjurAPIKey: {
		authMethod: AuthMethodConjur, parse: parseConjurAPIKey,
		settings: []field{{name: "login", required: true}, {name: "secret_env", required: true}},
	},
	TypeConjurJWT: {
		authMethod: AuthMethodConjur, parse: parseConjurJWT, token: true,
		settings: []field{{name: "service_id", required: true}},
	},
}

// conjurLogin describes a sign-in request. path is relative to the Conjur URL,
// and {account} in it stands for the account. body runs at each sign-in.
type conjurLogin struct {
	path        string
	contentType string
	body        func() (string, error)
}

func parseConjurAPIKey(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[conjurAPIKeySettings](c)
	if err != nil {
		return nil, err
	}
	return conjurBuilder(conjurLogin{
		path:        "/authn/{account}/" + url.PathEscape(settings.Login) + "/authenticate",
		contentType: "text/plain",
		body:        func() (string, error) { return fromEnvironment(settings.SecretEnv) },
	}), nil
}

func parseConjurJWT(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[conjurJWTSettings](c)
	if err != nil {
		return nil, err
	}
	return conjurBuilder(conjurLogin{
		path:        "/authn-jwt/" + url.PathEscape(settings.ServiceID) + "/{account}/authenticate",
		contentType: "application/x-www-form-urlencoded",
		body: func() (string, error) {
			token, err := settings.Token.read()
			if err != nil {
				return "", err
			}
			return url.Values{"jwt": {token}}.Encode(), nil
		},
	}), nil
}

func conjurBuilder(login conjurLogin) buildSigner {
	return func(p Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
		address, err := fetch.BaseURL("settings "+settingConjurURL, p.Settings[settingConjurURL],
			"https://conjur.example.com")
		if err != nil {
			return nil, err
		}
		account := p.Settings[settingConjurAccount]
		if account == "" {
			return nil, fmt.Errorf("settings must set %s", settingConjurAccount)
		}
		endpoint := address.String() +
			strings.ReplaceAll(login.path, "{account}", url.PathEscape(account))
		return &conjurSigner{
			host: address.Host, endpoint: endpoint, login: login, now: time.Now,
			client: loginClient(p, base),
		}, nil
	}
}

// conjurSigner signs in to Conjur and adds the token to each request. It keeps
// the token in memory, and signs in again before the token expires.
type conjurSigner struct {
	host     string
	endpoint string
	login    conjurLogin
	client   *http.Client
	now      func() time.Time

	mu        sync.Mutex
	token     string
	refreshAt time.Time
}

func (c *conjurSigner) Sign(request *http.Request) error {
	if request.URL.Host != c.host {
		return fmt.Errorf("refused to send a Conjur token to %q: the source's url is %s",
			request.URL.Host, c.host)
	}
	token, err := c.accessToken(request.Context())
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", `Token token="`+token+`"`)
	return nil
}

func (c *conjurSigner) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.refreshAt) {
		return c.token, nil
	}
	token, err := c.authenticate(ctx)
	if err != nil {
		return "", err
	}
	c.token, c.refreshAt = token, c.now().Add(conjurTokenLifetime)
	return token, nil
}

// authenticate exchanges the credential for an access token. If the response
// has no usable token, the error gives only the HTTP status, never the response
// body.
func (c *conjurSigner) authenticate(ctx context.Context) (string, error) {
	body, err := c.login.body()
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint,
		strings.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build Conjur authentication: %w", err)
	}
	request.Header.Set("Content-Type", c.login.contentType)
	// The Authorization header needs the token in base64, and Conjur can return
	// it that way.
	request.Header.Set("Accept-Encoding", "base64")
	response, err := c.client.Do(request)
	if err != nil {
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return "", fmt.Errorf("conjur authentication: %w", err)
	}
	defer response.Body.Close() //nolint:errcheck // The body is fully read or abandoned.
	data, err := io.ReadAll(io.LimitReader(response.Body, maxConjurToken))
	token := strings.TrimSpace(string(data))
	if err != nil || response.StatusCode != http.StatusOK || token == "" {
		return "", fmt.Errorf("conjur authentication: HTTP %d", response.StatusCode)
	}
	return token, nil
}
