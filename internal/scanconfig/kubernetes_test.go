package scanconfig_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

var kubernetesSignIn = sdk.SignIn{AuthMethods: []string{"kubernetes"}}

func kubernetesSource(t *testing.T, credential string) scanconfig.Source {
	t.Helper()
	return load(t, "sources:\n  k:\n    integration: kubernetes\n    hosts: [k8s.example]\n"+
		"    credential: "+credential+"\n").Sources["k"]
}

func signedHeader(t *testing.T, signer scanconfig.Signer) (string, error) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		"https://k8s.example/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Sign(request); err != nil {
		return "", err
	}
	return request.Header.Get("Authorization"), nil
}

func TestKubernetesTokenFileIsReadForEveryRequest(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	write := func(token string) {
		if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("first-token")
	p := kubernetesSource(t, "{type: kubernetes_token_file, token_file: "+file+"}")
	signer, err := p.Signer(kubernetesSignIn, nil)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if got, _ := signedHeader(t, signer); got != "Bearer first-token" {
		t.Errorf("first header = %q", got)
	}
	write("rotated-token")
	if got, _ := signedHeader(t, signer); got != "Bearer rotated-token" {
		t.Errorf("header after rotation = %q", got)
	}
}

func TestKubernetesTokenFileFailures(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		filepath.Join(dir, "missing"): "read token file",
		empty:                         "is empty",
	} {
		p := kubernetesSource(t, "{type: kubernetes_token_file, token_file: "+file+"}")
		signer, err := p.Signer(kubernetesSignIn, nil)
		if err != nil {
			t.Fatalf("Signer: %v", err)
		}
		if _, err := signedHeader(t, signer); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("token file %s: error = %v, want %q", file, err, want)
		}
	}
}

func TestKubernetesTokenFromEnvironment(t *testing.T) {
	t.Setenv("ILUNE_TEST_K8S_TOKEN", "env-token")
	p := kubernetesSource(t, "{type: bearer_token, secret_env: ILUNE_TEST_K8S_TOKEN}")
	signer, err := p.Signer(sdk.SignIn{AuthMethods: []string{"kubernetes", "bearer"}}, nil)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if got, _ := signedHeader(t, signer); got != "Bearer env-token" {
		t.Errorf("header = %q", got)
	}
	t.Setenv("ILUNE_TEST_K8S_TOKEN", "")
	if _, err := p.Signer(sdk.SignIn{AuthMethods: []string{"bearer"}}, nil); err == nil ||
		!strings.Contains(err.Error(), "ILUNE_TEST_K8S_TOKEN is not set") {
		t.Errorf("error = %v, want the unset variable named", err)
	}
}

func TestKubernetesCredentialsAreCheckedOnLoad(t *testing.T) {
	for credential, want := range map[string]string{
		"{type: bearer_token}":                        "secret_env",
		"{type: kubernetes_token_file, file: /tmp/x}": "file",
	} {
		path := writeFile(t, "sources:\n  k:\n    integration: kubernetes\n"+
			"    hosts: [k8s.example]\n    credential: "+credential+"\n")
		_, _, err := scanconfig.Load(path, options())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("credential %s: error = %v, want it to mention %q", credential, err, want)
		}
	}
	p := kubernetesSource(t, "{type: kubernetes_token_file}")
	if _, err := p.Signer(sdk.SignIn{AuthMethods: []string{"azure"}}, nil); err == nil ||
		!strings.Contains(err.Error(), "kubernetes authentication method") {
		t.Errorf("error = %v, want the authentication method refused", err)
	}
}

func TestBearerTokenFromEnvironment(t *testing.T) {
	t.Setenv("ILUNE_TEST_BEARER", "bearer-value")
	p := load(t, "sources:\n  g:\n    integration: gitlab\n    hosts: [gitlab.example]\n"+
		"    credential: {type: bearer_token, secret_env: ILUNE_TEST_BEARER}\n").Sources["g"]
	signer, err := p.Signer(sdk.SignIn{AuthMethods: []string{"bearer"}}, nil)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if got, _ := signedHeader(t, signer); got != "Bearer bearer-value" {
		t.Errorf("header = %q", got)
	}
	t.Setenv("ILUNE_TEST_BEARER", "")
	if _, err := p.Signer(sdk.SignIn{AuthMethods: []string{"bearer"}}, nil); err == nil {
		t.Error("an unset token variable was accepted")
	}
}
