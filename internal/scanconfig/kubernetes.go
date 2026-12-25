package scanconfig

import (
	"fmt"
	"net/http"
	"os"
	"strings"
)

// AuthMethodKubernetes sends a Kubernetes service account token as a bearer token.
const AuthMethodKubernetes = "kubernetes"

// TypeKubernetesTokenFile reads a token from a file before every request,
// because Kubernetes replaces the token in the file regularly. Inside a pod,
// the file defaults to the pod's service account token. For a token in an
// environment variable, use bearer_token.
const TypeKubernetesTokenFile = "kubernetes_token_file" //nolint:gosec // G101: a type name.

const maxTokenBytes = 64 << 10

type kubernetesTokenFileSettings struct {
	TokenFile string `yaml:"token_file"`
}

var kubernetesTypes = map[string]credentialType{
	TypeKubernetesTokenFile: {
		authMethod: AuthMethodKubernetes, parse: parseKubernetesTokenFile,
		settings: []field{{name: "token_file"}},
	},
}

func parseKubernetesTokenFile(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[kubernetesTokenFileSettings](c)
	if err != nil {
		return nil, err
	}
	if settings.TokenFile == "" {
		settings.TokenFile = kubernetesTokenFile
	}
	return func(Source, map[string]string, http.RoundTripper) (Signer, error) {
		return bearerToken(func() (string, error) { return readToken(settings.TokenFile) }), nil
	}, nil
}

// readToken reads a token file. Its error names the file, never its content.
func readToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	if info.Size() > maxTokenBytes {
		return "", fmt.Errorf("token file %s is larger than %d bytes", path, maxTokenBytes)
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user names the token file.
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return token, nil
}

// bearerToken returns the token to add to each request.
type bearerToken func() (string, error)

func (b bearerToken) Sign(request *http.Request) error {
	token, err := b()
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return nil
}
