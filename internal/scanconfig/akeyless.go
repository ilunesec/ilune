package scanconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodAkeyless signs in to Akeyless. The Akeyless API expects the token
// in the JSON body of each request.
const AuthMethodAkeyless = "akeyless"

// Credential types for signing in to Akeyless.
//
//nolint:gosec // G101: credential type names, not credentials.
const (
	// TypeAkeylessAPIKey signs in with an access ID and an access key. The key
	// comes from the environment variable named in secret_env.
	TypeAkeylessAPIKey = "akeyless_api_key"
	// TypeAkeylessJWT signs in with an access ID and a JWT, such as a CI job or
	// Kubernetes workload token. The JWT comes from a file or an environment
	// variable.
	TypeAkeylessJWT = "akeyless_jwt"
)

const (
	// akeylessTokenLifetime is how long Ilune uses an Akeyless token. Ilune then
	// requests a new one, before the old one expires.
	akeylessTokenLifetime = 30 * time.Minute
	maxAkeylessAnswer     = 1 << 20
	settingAkeylessAPIURL = "api_url"
	defaultAkeylessAPIURL = "https://api.akeyless.io"
)

type akeylessAPIKeySettings struct {
	AccessID  string `yaml:"access_id"`
	SecretEnv string `yaml:"secret_env"`
}

type akeylessJWTSettings struct {
	AccessID string      `yaml:"access_id"`
	Token    issuedToken `yaml:",inline"`
}

var akeylessTypes = map[string]credentialType{
	TypeAkeylessAPIKey: {
		authMethod: AuthMethodAkeyless, parse: parseAkeylessAPIKey,
		settings: []field{{name: "access_id", required: true}, {name: "secret_env", required: true}},
	},
	TypeAkeylessJWT: {
		authMethod: AuthMethodAkeyless, parse: parseAkeylessJWT, token: true,
		settings: []field{{name: "access_id", required: true}},
	},
}

func parseAkeylessAPIKey(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[akeylessAPIKeySettings](c)
	if err != nil {
		return nil, err
	}
	return akeylessBuilder(func() (map[string]string, error) {
		key, err := fromEnvironment(settings.SecretEnv)
		if err != nil {
			return nil, err
		}
		return map[string]string{
			"access-type": "api_key", "access-id": settings.AccessID, "access-key": key,
		}, nil
	}), nil
}

func parseAkeylessJWT(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[akeylessJWTSettings](c)
	if err != nil {
		return nil, err
	}
	return akeylessBuilder(func() (map[string]string, error) {
		token, err := settings.Token.read()
		if err != nil {
			return nil, err
		}
		return map[string]string{"access-type": "jwt", "access-id": settings.AccessID, "jwt": token}, nil
	}), nil
}

// akeylessBuilder uses the API address from the source's settings, such as the
// address of an Akeyless gateway. If none is set, it uses Akeyless's hosted
// API.
func akeylessBuilder(body func() (map[string]string, error)) buildSigner {
	return func(p Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
		address := p.Settings[settingAkeylessAPIURL]
		if address == "" {
			address = defaultAkeylessAPIURL
		}
		api, err := fetch.BaseURL("settings "+settingAkeylessAPIURL, address, defaultAkeylessAPIURL)
		if err != nil {
			return nil, err
		}
		return &akeylessSigner{
			host: api.Host, auth: api.String() + "/auth", body: body,
			now:    time.Now,
			client: loginClient(p, base),
		}, nil
	}
}

// akeylessSigner signs in to Akeyless and adds the token to each request. It
// keeps the token in memory, and signs in again before the token expires.
type akeylessSigner struct {
	host   string
	auth   string
	body   func() (map[string]string, error)
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	token     string
	refreshAt time.Time
}

func (a *akeylessSigner) Sign(request *http.Request) error {
	if request.URL.Host != a.host {
		return fmt.Errorf("refused to send an Akeyless token to %q: the source's api_url is %s",
			request.URL.Host, a.host)
	}
	token, err := a.currentToken(request.Context())
	if err != nil {
		return err
	}
	return withToken(request, token)
}

// withToken adds the token to the request's JSON body, or creates a body if
// there is none.
func withToken(request *http.Request, token string) error {
	fields := map[string]any{}
	if request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			return fmt.Errorf("read Akeyless request body: %w", err)
		}
		defer body.Close() //nolint:errcheck // A copy of an in-memory body.
		if err := json.NewDecoder(body).Decode(&fields); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("akeyless request body is not a JSON object: %w", err)
		}
	}
	fields["token"] = token
	data, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("encode Akeyless request body: %w", err)
	}
	request.Body = io.NopCloser(bytes.NewReader(data))
	request.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	request.ContentLength = int64(len(data))
	request.Header.Set("Content-Type", "application/json")
	return nil
}

func (a *akeylessSigner) currentToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && a.now().Before(a.refreshAt) {
		return a.token, nil
	}
	token, err := a.signIn(ctx)
	if err != nil {
		return "", err
	}
	a.token, a.refreshAt = token, a.now().Add(akeylessTokenLifetime)
	return token, nil
}

// signIn exchanges the credential for a token. If the response has no usable
// token, the error gives only the HTTP status, never the response body.
func (a *akeylessSigner) signIn(ctx context.Context) (string, error) {
	fields, err := a.body()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return "", fmt.Errorf("encode Akeyless sign-in: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.auth, bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("build Akeyless sign-in: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return "", fmt.Errorf("akeyless sign-in: %w", err)
	}
	defer response.Body.Close() //nolint:errcheck // The body is fully read or abandoned.
	return readAkeylessToken(response)
}

func readAkeylessToken(response *http.Response) (string, error) {
	var answer struct {
		Token string `json:"token"`
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAkeylessAnswer))
	if err != nil || response.StatusCode != http.StatusOK ||
		json.Unmarshal(body, &answer) != nil || answer.Token == "" {
		return "", fmt.Errorf("akeyless sign-in: HTTP %d", response.StatusCode)
	}
	return answer.Token, nil
}
