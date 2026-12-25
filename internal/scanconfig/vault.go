package scanconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AuthMethodVault signs in to HashiCorp Vault and sends a Vault token.
const AuthMethodVault = "vault"

// Credential types for signing in to HashiCorp Vault.
const (
	// TypeVaultToken uses a Vault token from an environment variable. Like
	// azure_cli, it is meant for evaluation.
	TypeVaultToken = "vault_token"
	// TypeVaultAppRole logs in with an AppRole role ID and secret ID.
	TypeVaultAppRole = "vault_approle"
	// TypeVaultJWT logs in with a JWT, such as a CI job or cloud workload
	// token. The JWT comes from a file or an environment variable.
	TypeVaultJWT = "vault_jwt"
	// TypeVaultKubernetes logs in with the pod's service account token.
	TypeVaultKubernetes = "vault_kubernetes"
)

// kubernetesTokenFile is where Kubernetes mounts a pod's service account token.
//
//nolint:gosec // G101: a file path, not a credential.
const kubernetesTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

const maxLoginBytes = 1 << 20

var mountPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

type vaultTokenSettings struct {
	SecretEnv string `yaml:"secret_env"`
}

type vaultAppRoleSettings struct {
	Mount     string `yaml:"mount"`
	RoleID    string `yaml:"role_id"`
	SecretEnv string `yaml:"secret_env"`
}

// vaultJWTSettings holds the settings of vault_jwt and vault_kubernetes. Both
// log in with a role and a token.
type vaultJWTSettings struct {
	Mount string      `yaml:"mount"`
	Role  string      `yaml:"role"`
	Token issuedToken `yaml:",inline"`
}

var vaultTypes = map[string]credentialType{
	TypeVaultToken: {
		authMethod: AuthMethodVault, parse: parseVaultToken,
		settings: []field{{name: "secret_env", required: true}},
	},
	TypeVaultAppRole: {
		authMethod: AuthMethodVault, parse: parseVaultAppRole,
		settings: []field{
			{name: "mount"},
			{name: "role_id", required: true},
			{name: "secret_env", required: true},
		},
	},
	TypeVaultJWT: {
		authMethod: AuthMethodVault, parse: vaultJWTParser("jwt", ""), token: true,
		settings: []field{{name: "mount"}, {name: "role", required: true}},
	},
	TypeVaultKubernetes: {
		authMethod: AuthMethodVault, parse: vaultJWTParser("kubernetes", kubernetesTokenFile),
		settings: []field{{name: "mount"}, {name: "role", required: true}, {name: "token_file"}},
	},
}

func parseVaultToken(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[vaultTokenSettings](c)
	if err != nil {
		return nil, err
	}
	return func(Source, map[string]string, http.RoundTripper) (Signer, error) {
		token, err := fromEnvironment(settings.SecretEnv)
		if err != nil {
			return nil, err
		}
		login := func(context.Context, string) (string, time.Duration, error) {
			return token, 0, nil
		}
		return newVaultSigner(login, time.Now), nil
	}, nil
}

func parseVaultAppRole(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[vaultAppRoleSettings](c)
	if err != nil {
		return nil, err
	}
	if settings.Mount == "" {
		settings.Mount = "approle"
	}
	if err := checkMount(c.Type, settings.Mount); err != nil {
		return nil, err
	}
	return func(p Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
		secretID, err := fromEnvironment(settings.SecretEnv)
		if err != nil {
			return nil, err
		}
		body := func() (map[string]string, error) {
			return map[string]string{"role_id": settings.RoleID, "secret_id": secretID}, nil
		}
		return newVaultSigner(vaultLogin(loginClient(p, base), settings.Mount, body), time.Now), nil
	}, nil
}

// vaultJWTParser is for the types that log in with a role and a token. If the
// credential does not say where the token is, the token comes from defaultFile.
func vaultJWTParser(defaultMount, defaultFile string) func(Credential) (buildSigner, error) {
	return func(c Credential) (buildSigner, error) {
		settings, err := decodeSettings[vaultJWTSettings](c)
		if err != nil {
			return nil, err
		}
		if settings.Mount == "" {
			settings.Mount = defaultMount
		}
		if settings.Token == (issuedToken{}) {
			settings.Token.File = defaultFile
		}
		if err := checkMount(c.Type, settings.Mount); err != nil {
			return nil, err
		}
		return func(p Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
			body := func() (map[string]string, error) {
				jwt, err := settings.Token.read()
				if err != nil {
					return nil, err
				}
				return map[string]string{"role": settings.Role, "jwt": jwt}, nil
			}
			return newVaultSigner(vaultLogin(loginClient(p, base), settings.Mount, body), time.Now), nil
		}, nil
	}
}

func checkMount(credentialType, mount string) error {
	if !mountPattern.MatchString(mount) {
		return fmt.Errorf("credential type %q: mount %q must be a path such as approle, "+
			"without leading or trailing slashes", credentialType, mount)
	}
	return nil
}

func fromEnvironment(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("environment variable %s is not set", name)
	}
	return value, nil
}

// loginFunc logs in to the Vault at address. It returns a token and how long
// the token lasts. Zero means that it does not expire.
type loginFunc func(ctx context.Context, address string) (string, time.Duration, error)

// vaultLogin logs in through one of Vault's auth methods. The login secret goes
// only to address. The guarded client has already allowed that host, and
// redirects are not followed.
func vaultLogin(
	client *http.Client, mount string, body func() (map[string]string, error),
) loginFunc {
	path := "auth/" + mount + "/login"
	return func(ctx context.Context, address string) (string, time.Duration, error) {
		payload, err := body()
		if err != nil {
			return "", 0, fmt.Errorf("vault login at %s: %w", path, err)
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return "", 0, fmt.Errorf("vault login at %s: %w", path, err)
		}
		// G704: address is a host the guarded client already allowed.
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, //nolint:gosec // see above
			address+"/v1/"+path, bytes.NewReader(data))
		if err != nil {
			return "", 0, fmt.Errorf("vault login at %s: %w", path, err)
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request) //nolint:gosec // G704: an allowed host, as above.
		if err != nil {
			// The *url.Error repeats the URL, so show only its cause.
			if cause := errors.Unwrap(err); cause != nil {
				err = cause
			}
			return "", 0, fmt.Errorf("vault login at %s: %w", path, err)
		}
		defer response.Body.Close() //nolint:errcheck // The body is fully read or abandoned.
		return loginResult(response, path)
	}
}

func loginResult(response *http.Response, path string) (string, time.Duration, error) {
	data, err := io.ReadAll(io.LimitReader(response.Body, maxLoginBytes))
	if err != nil {
		return "", 0, fmt.Errorf("vault login at %s: read response: %w", path, err)
	}
	var result struct {
		Errors []string `json:"errors"`
		Auth   *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	decodeErr := json.Unmarshal(data, &result)
	if response.StatusCode != http.StatusOK {
		// Vault's login errors describe the problem, such as "invalid role ID".
		// They never contain the secret.
		reason := ""
		if len(result.Errors) > 0 {
			reason = " " + strings.Join(result.Errors, "; ")
		}
		return "", 0, fmt.Errorf("vault login at %s: HTTP %d%s", path, response.StatusCode, reason)
	}
	if decodeErr != nil || result.Auth == nil || result.Auth.ClientToken == "" {
		return "", 0, fmt.Errorf("vault login at %s returned no token", path)
	}
	return result.Auth.ClientToken, time.Duration(result.Auth.LeaseDuration) * time.Second, nil
}

// vaultSigner logs in to Vault and adds the token to each request. It keeps one
// token for each Vault address, and logs in again shortly before a token
// expires.
type vaultSigner struct {
	login loginFunc
	now   func() time.Time

	mu     sync.Mutex
	tokens map[string]vaultToken
}

type vaultToken struct {
	value string
	// refreshAt is when to log in again. Zero means never.
	refreshAt time.Time
}

func newVaultSigner(login loginFunc, now func() time.Time) *vaultSigner {
	return &vaultSigner{login: login, now: now, tokens: map[string]vaultToken{}}
}

func (v *vaultSigner) Sign(request *http.Request) error {
	token, err := v.token(request.Context(), "https://"+request.URL.Host)
	if err != nil {
		return err
	}
	request.Header.Set("X-Vault-Token", token)
	return nil
}

// token returns a token for the Vault at address. It holds the lock while it
// logs in, so that parallel requests share one login.
func (v *vaultSigner) token(ctx context.Context, address string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	cached, ok := v.tokens[address]
	if ok && (cached.refreshAt.IsZero() || v.now().Before(cached.refreshAt)) {
		return cached.value, nil
	}
	value, ttl, err := v.login(ctx, address)
	if err != nil {
		return "", err
	}
	token := vaultToken{value: value}
	if ttl > 0 {
		token.refreshAt = v.now().Add(ttl - min(tokenRefreshMargin, ttl/2))
	}
	v.tokens[address] = token
	return value, nil
}
