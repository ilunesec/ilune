package scanconfig_test

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

var allMethods = []string{
	scanconfig.AuthMethodAzure, scanconfig.AuthMethodVault, scanconfig.AuthMethodKubernetes,
	scanconfig.AuthMethodBearer, scanconfig.AuthMethodGitHub, scanconfig.AuthMethodAWS,
	scanconfig.AuthMethodGoogle, scanconfig.AuthMethodConjur, scanconfig.AuthMethodAkeyless,
	scanconfig.AuthMethodOAuth2,
}

// Most of these accept every credential type, so that tests can combine them
// freely. vault is strict, like a real integration.
var integrations = func() map[string]sdk.Metadata {
	all := map[string]sdk.Metadata{
		"vault": {
			ID: "vault", SignIn: sdk.SignIn{AuthMethods: []string{scanconfig.AuthMethodVault}},
			Config: []sdk.ConfigField{
				{Name: "address", Help: "The Vault address.", Required: true},
				{Name: "namespace", Help: "The namespace."},
				{Name: "mount", Help: "The KV mount.", Required: true, Default: "secret"},
			},
		},
	}
	for _, id := range []string{
		"entra", "github", "delinea_secret_server", "aws", "akeyless",
		"kubernetes", "gitlab", "gcp", "conjur", "x", "azure",
	} {
		all[id] = sdk.Metadata{
			ID: id, SignIn: sdk.SignIn{AuthMethods: allMethods},
			Config: []sdk.ConfigField{
				{Name: "tenant_id"},
				{Name: "api_url"},
				{Name: "url"},
				{Name: "account"},
				{Name: "subscriptions"},
			},
		}
	}
	return all
}()

func options() scanconfig.Options {
	return scanconfig.Options{Integrations: integrations, LookupEnv: os.LookupEnv}
}

const validFile = `
sources:
  test-tenant:
    integration: "entra"
    credential:
      type: "azure_cli"
    hosts: ["graph.microsoft.com"]
    settings:
      tenant_id: "11111111-1111-1111-1111-111111111111"
    env: "prod"
`

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ilune.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write the file: %v", err)
	}
	return path
}

func load(t *testing.T, content string) scanconfig.File {
	t.Helper()
	file, _, err := scanconfig.Load(writeFile(t, content), options())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return file
}

func loadError(t *testing.T, content string) error {
	t.Helper()
	_, _, err := scanconfig.Load(writeFile(t, content), options())
	return err
}

func TestLoad(t *testing.T) {
	got := load(t, validFile).Sources["test-tenant"]
	if got.Key != "test-tenant" || got.Name != "test-tenant" || got.Integration != "entra" {
		t.Errorf("source = %+v, want key and name test-tenant and integration entra", got)
	}
	if got.Credential.Type != scanconfig.TypeAzureCLI || got.Settings["tenant_id"] != testGUID {
		t.Errorf("source = %+v, want an azure_cli credential for tenant %s", got, testGUID)
	}
	if got.Env != "production" {
		t.Errorf("env = %q, want prod stored as production", got.Env)
	}
}

func TestLoadReadsTheServerAndNames(t *testing.T) {
	t.Setenv("ILUNE_TEST_SERVER", "https://ilune.example.com")
	t.Setenv("ILUNE_TEST_TOKEN", "not-a-real-token")
	file := load(t, `
server:
  url: "${ILUNE_TEST_SERVER}/ilune"
  token: "${ILUNE_TEST_TOKEN}"
sources:
  key:
    integration: "x"
    name: "Contoso tenant"
    credential: {type: "azure_cli"}
    hosts: ["a.example"]
`)
	if file.Server == nil || file.Server.URL != "https://ilune.example.com/ilune" ||
		file.Server.TokenVariable != "ILUNE_TEST_TOKEN" {
		t.Errorf("server = %+v, want the expanded URL and the token's variable", file.Server)
	}
	if got := file.Sources["key"]; got.Name != "Contoso tenant" || got.Env != "" {
		t.Errorf("source = %+v, want the name set and no env", got)
	}
}

func TestLoadRejectsInvalidFiles(t *testing.T) {
	entry := func(body string) string { return "sources:\n  p:\n" + body }
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{"not YAML", "sources: [", "YAML syntax"},
		{"no sources", "sources: {}", "sources lists no sources"},
		{
			"misspelt setting",
			entry("    integration: x\n    host: [a]\n    credential: {type: azure_cli}\n"),
			`has no key "host"; did you mean "hosts"?`,
		},
		{
			"missing integration",
			entry("    hosts: [a.example]\n    credential: {type: azure_cli}\n"),
			"sources.p needs integration",
		},
		{
			"unknown integration",
			entry("    integration: entr\n    hosts: [a.example]\n    credential: {type: azure_cli}\n"),
			`"entr" is not an integration; did you mean "entra"?`,
		},
		{
			"no hosts",
			entry("    integration: x\n    credential: {type: azure_cli}\n"),
			"sources.p needs hosts",
		},
		{
			"empty hosts",
			entry("    integration: x\n    hosts: []\n    credential: {type: azure_cli}\n"),
			"must list at least one host",
		},
		{
			"host with a scheme",
			entry("    integration: x\n    hosts: ['https://a.example']\n" +
				"    credential: {type: azure_cli}\n"),
			"lower-case host name",
		},
		{
			"host pattern *.com",
			entry("    integration: x\n    hosts: ['*.com']\n    credential: {type: azure_cli}\n"),
			"two or more labels",
		},
		{
			"host pattern *.",
			entry("    integration: x\n    hosts: ['*.']\n    credential: {type: azure_cli}\n"),
			"two or more labels",
		},
		{
			"host pattern **.a.example",
			entry("    integration: x\n    hosts: ['**.a.example']\n    credential: {type: azure_cli}\n"),
			"two or more labels",
		},
		{
			"host pattern a.*.example",
			entry("    integration: x\n    hosts: ['a.*.example']\n    credential: {type: azure_cli}\n"),
			"two or more labels",
		},
		{
			"host pattern *.a..example",
			entry("    integration: x\n    hosts: ['*.a..example']\n    credential: {type: azure_cli}\n"),
			"two or more labels",
		},
		{
			"unknown credential type",
			entry("    integration: x\n    hosts: [a.example]\n    credential: {type: password}\n"),
			`credential.type "password" is not a credential type`,
		},
		{
			"credential type the integration does not accept",
			entry("    integration: vault\n    hosts: [a.example]\n    settings: {address: a}\n" +
				"    credential: {type: azure_cli}\n"),
			`"azure_cli" cannot sign in to integration "vault"; it accepts: vault_approle`,
		},
		{
			"certificate without a file",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: client_certificate, client_id: c}\n"),
			"credential needs certificate_file",
		},
		{
			"misspelt credential setting",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: client_certificate, clientid: c, certificate_file: f}\n"),
			`credential has no key "clientid"; did you mean "client_id"?`,
		},
		{
			"setting of another credential type",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: vault_token, secret_env: T, role: r}\n"),
			`credential has no key "role"; it takes: type, secret_env`,
		},
		{
			"setting of another azure type",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: azure_cli, secret_env: T}\n"),
			`credential has no key "secret_env"; it takes: type`,
		},
		{
			"vault login without a role",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: vault_jwt, token_file: /t}\n"),
			"credential needs role",
		},
		{
			"vault login without a token",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: vault_jwt, role: r}\n"),
			"credential needs token_file or token_env",
		},
		{
			"token from a file and a variable",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: conjur_jwt, service_id: s, token_file: /t, token_env: T}\n"),
			"sets both token_file and token_env",
		},
		{
			"token endpoint with a password",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: oauth2_client_credentials, " +
				"token_url: \"http://ilune@idp.example/t\", " +
				"client_id: c, secret_env: S}\n"),
			"token_url (not shown, as it may hold a password) must not hold an @",
		},
		{
			"token endpoint without a host",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: oauth2_client_credentials, token_url: \"https://:443/t\", " +
				"client_id: c, secret_env: S}\n"),
			"is not an https URL",
		},
		{
			"vault mount with slashes",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: vault_approle, mount: /approle/, role_id: r, secret_env: S}\n"),
			"without leading or trailing slashes",
		},
		{
			"secret without an environment variable",
			entry("    integration: x\n    hosts: [a.example]\n" +
				"    credential: {type: client_secret, client_id: c}\n"),
			"credential needs secret_env",
		},
		{
			"required integration setting missing",
			entry("    integration: vault\n    hosts: [a.example]\n" +
				"    credential: {type: vault_token, secret_env: T}\n"),
			"sources.p.settings needs address",
		},
		{
			"unknown integration setting",
			entry("    integration: vault\n    hosts: [a.example]\n" +
				"    settings: {address: a, addresss: b}\n" +
				"    credential: {type: vault_token, secret_env: T}\n"),
			`settings has no key "addresss"; did you mean "address"?`,
		},
		{
			"unknown environment",
			entry("    integration: x\n    hosts: [a.example]\n    credential: {type: azure_cli}\n" +
				"    env: qa\n"),
			`env "qa" is not an environment`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := loadError(t, tt.content)
			if err == nil {
				t.Fatal("Load accepted an invalid file")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, _, err := scanconfig.Load(filepath.Join(t.TempDir(), "absent.yaml"), options())
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v, want it to wrap os.ErrNotExist", err)
	}
}

func TestPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home folder")
	}
	for _, tt := range []struct{ flag, variable, want string }{
		{"flag.yaml", "env.yaml", "flag.yaml"},
		{"", "env.yaml", "env.yaml"},
		{"", "", filepath.Join(home, ".config", "ilune", "ilune.yaml")},
	} {
		got, err := scanconfig.Path(tt.flag, func(name string) string {
			if name == scanconfig.Variable {
				return tt.variable
			}
			return ""
		})
		if err != nil || got != tt.want {
			t.Errorf("Path(%q) with %s=%q = %q, %v; want %q", tt.flag, scanconfig.Variable,
				tt.variable, got, err, tt.want)
		}
	}
}

type fakeSigner struct {
	hosts []string
	err   error
}

func (f *fakeSigner) Sign(request *http.Request) error {
	f.hosts = append(f.hosts, request.URL.Hostname())
	if f.err != nil {
		return f.err
	}
	request.Header.Set("Authorization", "Bearer test-token")
	return nil
}

// startSource starts a fake provider and returns a guarded client that can
// reach only that provider.
func startSource(
	t *testing.T, handler http.HandlerFunc,
) (*httptest.Server, *http.Client, *fakeSigner) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	signer := &fakeSigner{}
	allowed := scanconfig.Source{Name: "test", Hosts: []string{"127.0.0.1"}}
	return server, allowed.Client(signer, server.Client().Transport), signer
}

func get(t *testing.T, client *http.Client, url string) error {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	return response.Body.Close()
}

func TestClientSignsRequestsToAllowedHosts(t *testing.T) {
	var header string
	server, client, signer := startSource(t, func(_ http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("Authorization")
	})
	if err := get(t, client, server.URL+"/v1.0/applications"); err != nil {
		t.Fatalf("request to an allowed host: %v", err)
	}
	if header != "Bearer test-token" || len(signer.hosts) != 1 {
		t.Errorf("Authorization header = %q after %d signings, want one signed request",
			header, len(signer.hosts))
	}
}

// Ilune must never create a credential for a host that is not allowed, or send
// one there.
func TestClientRefusesOtherHosts(t *testing.T) {
	server, client, signer := startSource(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
	})
	tests := []struct {
		name    string
		url     string
		wantErr string
	}{
		{"other host", "https://attacker.example/", `refused request to "attacker.example"`},
		{"plain http", "http://127.0.0.1/", "only https is allowed"},
		{"look-alike host", "https://127.0.0.1.attacker.example/", "refused request"},
		{"redirect to another host", server.URL + "/", `refused request to "attacker.example"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer.hosts = nil
			err := get(t, client, tt.url)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			for _, host := range signer.hosts {
				if strings.Contains(host, "attacker") {
					t.Errorf("a request to %q was signed", host)
				}
			}
		})
	}
}

func TestHostPatternsAllowOneLabel(t *testing.T) {
	allowed := scanconfig.Source{Hosts: []string{"management.azure.com", "*.vault.azure.net"}}
	tests := map[string]bool{
		"management.azure.com":             true,
		"billing.vault.azure.net":          true,
		"vault.azure.net":                  false,
		"a.billing.vault.azure.net":        false,
		"billing.vault.azure.net.attacker": false,
		"billingvault.azure.net":           false,
		"attacker.example":                 false,
		"azure.com":                        false,
		"Management.Azure.com":             true,
		"Billing.VAULT.azure.net":          true,
	}
	for host, want := range tests {
		if got := allowed.AllowsHost(host); got != want {
			t.Errorf("AllowsHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestClientReportsSignInFailures(t *testing.T) {
	called := false
	server, client, signer := startSource(t, func(http.ResponseWriter, *http.Request) {
		called = true
	})
	signer.err = errors.New("sign-in required")
	err := get(t, client, server.URL)
	if err == nil || !strings.Contains(err.Error(), "sign-in required") {
		t.Errorf("error = %v, want the sign-in failure", err)
	}
	if called {
		t.Error("a request was sent unsigned")
	}
}

// loadSource loads a file with one source, named p.
func loadSource(t *testing.T, integration, credential string) scanconfig.Source {
	t.Helper()
	content := "sources:\n  p:\n    integration: " + integration + "\n" +
		"    hosts: [127.0.0.1]\n    settings: {tenant_id: '11111111-1111-1111-1111-111111111111'}\n" +
		"    credential: " + credential + "\n"
	return load(t, content).Sources["p"]
}

var (
	azureSignIn = sdk.SignIn{AuthMethods: []string{scanconfig.AuthMethodAzure}}
	vaultSignIn = sdk.SignIn{AuthMethods: []string{scanconfig.AuthMethodVault}}
)

func TestSigner(t *testing.T) {
	t.Run("builds the named credential type", func(t *testing.T) {
		t.Setenv("ILUNE_TEST_SECRET", "not-a-real-secret")
		for credential, signIn := range map[string]sdk.SignIn{
			"{type: azure_cli}": azureSignIn,
			"{type: client_secret, client_id: c, secret_env: ILUNE_TEST_SECRET}": azureSignIn,
			"{type: vault_token, secret_env: ILUNE_TEST_SECRET}":                 vaultSignIn,
		} {
			if _, err := loadSource(t, "x", credential).Signer(signIn, nil); err != nil {
				t.Errorf("Signer for %s: %v", credential, err)
			}
		}
	})

	failures := []struct {
		name, credential string
		signIn           sdk.SignIn
		wantErr          string
	}{
		{
			"authentication method the connector does not accept", "{type: azure_cli}", vaultSignIn,
			`credential type "azure_cli" uses the azure authentication method, ` +
				`but integration "x" accepts only vault`,
		},
		{
			"secret variable not set",
			"{type: client_secret, client_id: c, secret_env: ILUNE_TEST_UNSET_SECRET}", azureSignIn,
			"environment variable ILUNE_TEST_UNSET_SECRET is not set",
		},
		{
			"vault token variable not set",
			"{type: vault_token, secret_env: ILUNE_TEST_UNSET_SECRET}", vaultSignIn,
			"environment variable ILUNE_TEST_UNSET_SECRET is not set",
		},
		{
			"certificate file missing",
			"{type: client_certificate, client_id: c, certificate_file: " +
				filepath.Join(t.TempDir(), "absent.pem") + "}", azureSignIn,
			"read the certificate file",
		},
		{
			"certificate file is not a certificate",
			"{type: client_certificate, client_id: c, certificate_file: " +
				writeFile(t, "not a certificate") + "}", azureSignIn,
			"parse the certificate file",
		},
	}
	for _, tt := range failures {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadSource(t, "x", tt.credential).Signer(tt.signIn, nil)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}

	t.Run("azure needs a tenant", func(t *testing.T) {
		p := loadSource(t, "x", "{type: azure_cli}")
		p.Settings = nil
		_, err := p.Signer(azureSignIn, nil)
		if err == nil || !strings.Contains(err.Error(), "settings must set tenant_id") {
			t.Errorf("error = %v, want the missing tenant", err)
		}
	})
}

// caSource loads a source for 127.0.0.1. It trusts caFile, unless caFile is
// empty.
func caSource(t *testing.T, caFile string) scanconfig.Source {
	t.Helper()
	content := "sources:\n  p:\n    integration: entra\n    hosts: [127.0.0.1]\n" +
		"    credential: {type: azure_cli}\n"
	if caFile != "" {
		content += "    ca_file: " + caFile + "\n"
	}
	return load(t, content).Sources["p"]
}

func TestCAFileIsTrusted(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, block, 0o600); err != nil {
		t.Fatal(err)
	}
	trusting := caSource(t, caFile).Client(&fakeSigner{}, nil)
	if err := get(t, trusting, server.URL); err != nil {
		t.Errorf("request with the CA file: %v", err)
	}
	plain := caSource(t, "").Client(&fakeSigner{}, nil)
	if err := get(t, plain, server.URL); err == nil ||
		!strings.Contains(err.Error(), "certificate") {
		t.Errorf("request without the CA file: error = %v, want a certificate error", err)
	}
}

func TestBadCAFileIsRefusedOnLoad(t *testing.T) {
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		notPEM: "holds no PEM certificates",
		filepath.Join(t.TempDir(), "missing.pem"): "read ca_file",
	} {
		path := writeFile(t, "sources:\n  p:\n    integration: entra\n    hosts: [a.example]\n"+
			"    credential: {type: azure_cli}\n    ca_file: "+file+"\n")
		_, _, err := scanconfig.Load(path, options())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Load with ca_file %s: error = %v, want %q", file, err, want)
		}
	}
}
