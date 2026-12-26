package scanconfig

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodGitHub signs in as a GitHub App installation.
const AuthMethodGitHub = "github"

// TypeGitHubApp signs a short-lived JWT with the App's private key. GitHub
// exchanges it for an installation token, which Ilune sends with every request.
const TypeGitHubApp = "github_app"

const (
	githubAPIVersion = "2026-03-10"
	// githubJWTLifetime must be under GitHub's limit of ten minutes.
	githubJWTLifetime = 9 * time.Minute
	maxGitHubLogin    = 1 << 20
)

type githubAppSettings struct {
	AppID          string `yaml:"app_id"`
	InstallationID string `yaml:"installation_id"`
	PrivateKeyFile string `yaml:"private_key_file"`
	APIURL         string `yaml:"api_url"`
}

var githubTypes = map[string]credentialType{
	TypeGitHubApp: {
		authMethod: AuthMethodGitHub, parse: parseGitHubApp,
		settings: []field{
			{name: "app_id", required: true},
			{name: "installation_id", required: true},
			{name: "private_key_file", required: true},
			{name: "api_url"},
		},
	},
}

func parseGitHubApp(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[githubAppSettings](c)
	if err != nil {
		return nil, err
	}
	api, err := checkGitHubApp(c.Type, &settings)
	if err != nil {
		return nil, err
	}
	return func(p Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
		key, err := readRSAKey(settings.PrivateKeyFile)
		if err != nil {
			return nil, err
		}
		return &githubAppSigner{
			settings: settings, api: api, key: key, now: time.Now,
			login: loginClient(p, base),
		}, nil
	}, nil
}

// checkGitHubApp checks the settings and returns the API address. If api_url is
// not set, it uses GitHub's public API and saves that address in settings.
func checkGitHubApp(credentialType string, settings *githubAppSettings) (*url.URL, error) {
	// This is a list and not a map, so that the same file always gives the same
	// error.
	for _, setting := range [...]struct{ name, value string }{
		{"app_id", settings.AppID}, {"installation_id", settings.InstallationID},
	} {
		if _, err := strconv.ParseUint(setting.value, 10, 64); err != nil {
			return nil, fmt.Errorf("%s %s %q is not a number",
				credentialType, setting.name, setting.value)
		}
	}
	if settings.APIURL == "" {
		settings.APIURL = "https://api.github.com"
	}
	return fetch.BaseURL(credentialType+" api_url", settings.APIURL, "https://api.github.com")
}

// readRSAKey reads an RSA private key from a PEM file. GitHub issues PKCS #1
// keys, but PKCS #8 works too. Errors name the file, never its content.
func readRSAKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user names the key file.
	if err != nil {
		return nil, fmt.Errorf("read private_key_file: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("private_key_file %s holds no PEM key", path)
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("private_key_file %s holds no RSA private key", path)
	}
	return key, nil
}

// githubAppSigner signs in to GitHub and adds the installation token to each
// request. It keeps the token in memory, and gets a new one shortly before it
// expires.
type githubAppSigner struct {
	settings githubAppSettings
	api      *url.URL
	key      *rsa.PrivateKey
	login    *http.Client
	now      func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (g *githubAppSigner) Sign(request *http.Request) error {
	if request.URL.Host != g.api.Host {
		return fmt.Errorf("refused to send a GitHub token to %q: the source's api_url is %s",
			request.URL.Host, g.api.Host)
	}
	token, err := g.installationToken(request.Context())
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	return nil
}

func (g *githubAppSigner) installationToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && g.now().Before(g.expires.Add(-tokenRefreshMargin)) {
		return g.token, nil
	}
	jwt, err := g.appJWT()
	if err != nil {
		return "", err
	}
	endpoint := g.api.JoinPath("app", "installations",
		url.PathEscape(g.settings.InstallationID), "access_tokens")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build GitHub App sign-in: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+jwt)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	response, err := g.login.Do(request)
	if err != nil {
		// The *url.Error repeats the URL, so show only its cause.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return "", fmt.Errorf("GitHub App sign-in: %w", err)
	}
	defer response.Body.Close() //nolint:errcheck // The body is fully read or abandoned.
	return g.readToken(response)
}

func (g *githubAppSigner) readToken(response *http.Response) (string, error) {
	if response.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("GitHub App sign-in for installation %s: HTTP %d",
			g.settings.InstallationID, response.StatusCode)
	}
	var answer struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxGitHubLogin))
	if err != nil || json.Unmarshal(body, &answer) != nil || answer.Token == "" {
		return "", errors.New("GitHub App sign-in returned no installation token")
	}
	g.token, g.expires = answer.Token, answer.ExpiresAt
	return g.token, nil
}

// appJWT makes the JWT that identifies the App to GitHub. It starts one minute
// in the past, as GitHub advises, in case the two clocks differ.
func (g *githubAppSigner) appJWT() (string, error) {
	now := g.now()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(githubJWTLifetime).Unix(),
		"iss": g.settings.AppID,
	})
	if err != nil {
		return "", fmt.Errorf("encode GitHub App JWT: %w", err)
	}
	signed := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign GitHub App JWT: %w", err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
