package scanconfig_test

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

func everyMethod() sdk.Metadata {
	return sdk.Metadata{
		ID: "every",
		SignIn: sdk.SignIn{AuthMethods: []string{
			scanconfig.AuthMethodAWS, scanconfig.AuthMethodOAuth2, scanconfig.AuthMethodGitHub,
			scanconfig.AuthMethodBearer, scanconfig.AuthMethodKubernetes,
			scanconfig.AuthMethodAkeyless, scanconfig.AuthMethodVault, scanconfig.AuthMethodGoogle,
			scanconfig.AuthMethodAzure, scanconfig.AuthMethodConjur,
		}},
		Config: []sdk.ConfigField{{Name: "tenant_id", Required: true}},
		Hosts:  func(map[string]string) []string { return []string{"api.example.com", "*.example.net"} },
	}
}

// parseEntry loads a rendered entry as the only source in a file.
func parseEntry(t *testing.T, entry string, meta sdk.Metadata) (scanconfig.Source, []string) {
	t.Helper()
	content := "sources:\n"
	for line := range strings.Lines(entry) {
		content += "  " + line
	}
	opts := scanconfig.Options{Integrations: map[string]sdk.Metadata{meta.ID: meta}}
	file, problems, err := scanconfig.Parse("ilune.yaml", []byte(content), opts)
	if err != nil {
		t.Fatalf("the entry does not parse back: %v\n%s", err, content)
	}
	var warnings []string
	for _, problem := range problems {
		warnings = append(warnings, problem.Message)
	}
	for _, source := range file.Sources {
		return source, warnings
	}
	t.Fatalf("the entry holds no source:\n%s", content)
	return scanconfig.Source{}, nil
}

func TestEveryCredentialTypeRendersAnEntryThatParsesBack(t *testing.T) {
	meta := everyMethod()
	source := scanconfig.EntrySource{
		Name: "Prod tenant", Settings: map[string]string{"tenant_id": "1111"}, Env: "production",
	}
	for _, credentialType := range scanconfig.CredentialTypes(meta) {
		source.CredentialType = credentialType
		entry, err := scanconfig.RenderEntry(source, meta)
		if err != nil {
			t.Errorf("RenderEntry(%s): %v", credentialType, err)
			continue
		}
		parsed, _ := parseEntry(t, entry.Text, meta)
		if parsed.Name != "Prod tenant" || parsed.Key != "Prod-tenant" ||
			parsed.Integration != "every" || parsed.Credential.Type != credentialType ||
			parsed.Settings["tenant_id"] != "1111" || parsed.Env != "production" ||
			!slices.Equal(parsed.Hosts, []string{"api.example.com", "*.example.net"}) {
			t.Errorf("RenderEntry(%s) parsed back as %+v:\n%s", credentialType, parsed, entry.Text)
		}
	}
}

func TestEntryUsesTheRecommendedCredentialTypeAndWarnsOfPlaceholders(t *testing.T) {
	meta := everyMethod()
	meta.SignIn.CredentialType = scanconfig.TypeWorkloadIdentity
	entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
		Name: "prod", Settings: map[string]string{"tenant_id": "1111"},
	}, meta)
	if err != nil {
		t.Fatalf("RenderEntry: %v", err)
	}
	want := `prod:
  integration: "every"
  credential:
    type: "workload_identity"
    client_id: "<application (client) ID>"
    token_file: "<file holding the federated token>"
  hosts: ["api.example.com", "*.example.net"]
  settings:
    tenant_id: "1111"
`
	if entry.Text != want || entry.CredentialType != scanconfig.TypeWorkloadIdentity {
		t.Errorf("RenderEntry = %s\n%s\nwant workload_identity\n%s", entry.CredentialType,
			entry.Text, want)
	}
	_, warnings := parseEntry(t, entry.Text, meta)
	placeholders := 0
	for _, warning := range warnings {
		if strings.Contains(warning, "placeholder") {
			placeholders++
		}
	}
	if placeholders != 2 {
		t.Errorf("warnings = %q, want one for each of the 2 placeholders", warnings)
	}
}

func TestEntryKeyIsTheNameWhenItCanBe(t *testing.T) {
	meta := everyMethod()
	for name, wantKey := range map[string]string{
		"prod-entra":   "prod-entra",
		"Prod Entra!":  "Prod-Entra",
		"all":          "source",
		"???":          "source",
		"_hidden name": "hidden-name",
	} {
		entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
			Name: name, Settings: map[string]string{"tenant_id": "1"},
			CredentialType: scanconfig.TypeAzureCLI,
		}, meta)
		if err != nil {
			t.Fatalf("RenderEntry(%q): %v", name, err)
		}
		parsed, _ := parseEntry(t, entry.Text, meta)
		if parsed.Key != wantKey || parsed.Name != name {
			t.Errorf("RenderEntry(%q): key %q, name %q; want key %q", name, parsed.Key,
				parsed.Name, wantKey)
		}
	}
}

func TestEntryIsRefusedWithoutAUsableTypeOrHost(t *testing.T) {
	noHosts := everyMethod()
	noHosts.Hosts = func(map[string]string) []string { return nil }
	unset := everyMethod()
	unset.Hosts = nil
	azureOnly := everyMethod()
	azureOnly.SignIn.AuthMethods = []string{scanconfig.AuthMethodAzure}
	settings := map[string]string{"tenant_id": "1"}
	for name, test := range map[string]struct {
		meta           sdk.Metadata
		credentialType string
		want           error
	}{
		"no type and none recommended": {everyMethod(), "", scanconfig.ErrCredentialType},
		"a type of another method": {
			azureOnly, scanconfig.TypeVaultToken, scanconfig.ErrCredentialType,
		},
		"an unknown type":          {everyMethod(), "password", scanconfig.ErrCredentialType},
		"no host for the settings": {noHosts, scanconfig.TypeAzureCLI, scanconfig.ErrNoEntry},
		"no Hosts declared":        {unset, scanconfig.TypeAzureCLI, scanconfig.ErrNoEntry},
	} {
		_, err := scanconfig.RenderEntry(scanconfig.EntrySource{
			Name: "prod", Settings: settings, CredentialType: test.credentialType,
		}, test.meta)
		if !errors.Is(err, test.want) {
			t.Errorf("%s: error = %v, want %v", name, err, test.want)
		}
	}
}

func TestEntryThatWouldNotParseIsRefused(t *testing.T) {
	_, err := scanconfig.RenderEntry(scanconfig.EntrySource{
		Name: "prod", Settings: map[string]string{"tenant_id": "${UNSET_VARIABLE}"},
		CredentialType: scanconfig.TypeAzureCLI,
	}, everyMethod())
	if !errors.Is(err, scanconfig.ErrNoEntry) || !strings.Contains(err.Error(), "UNSET_VARIABLE") ||
		strings.Contains(err.Error(), "ilune.yaml:") {
		t.Errorf("error = %v, want ErrNoEntry naming the variable, without file lines", err)
	}
}

// ilune validate only warns about a placeholder, so the scan has to refuse it.
func TestPlaceholderIsRefusedAtSignIn(t *testing.T) {
	meta := everyMethod()
	meta.SignIn.CredentialType = scanconfig.TypeWorkloadIdentity
	entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
		Name: "prod", Settings: map[string]string{"tenant_id": "1"},
	}, meta)
	if err != nil {
		t.Fatalf("RenderEntry: %v", err)
	}
	source, _ := parseEntry(t, entry.Text, meta)
	if _, err := source.Signer(meta.SignIn, nil); err == nil ||
		!strings.Contains(err.Error(), "credential.client_id still holds a placeholder") {
		t.Errorf("Signer with placeholders: error = %v, want client_id refused", err)
	}
}

// If one setting holds a placeholder, the type's own checks give a warning and
// not an error. The user must still see it, because it may point to a real
// mistake in another setting.
func TestPlaceholderDoesNotHideTheTypesChecks(t *testing.T) {
	meta := everyMethod()
	entry := "prod:\n  integration: every\n  hosts: [api.example.com]\n" +
		"  settings: {tenant_id: \"1\"}\n  env: production\n" +
		"  credential:\n    type: oauth2_client_credentials\n    client_id: \"<client id>\"\n" +
		"    secret_env: SECRET\n    token_url: \"http://idp.example.com/token\"\n"
	_, warnings := parseEntry(t, entry, meta)
	if !slices.ContainsFunc(warnings, func(w string) bool {
		return strings.Contains(w, "token_url") && strings.Contains(w, "placeholders are replaced")
	}) {
		t.Errorf("warnings = %q, want the token_url refused beside the placeholder", warnings)
	}
}

// secretVariable matches a generated variable name. It includes the key and a
// hash of the source's name.
var secretVariable = regexp.MustCompile(`secret_env: "(ILUNE_[A-Z0-9_]+_[0-9A-F]{6}_SECRET)"`)

// Two sources must never share a secret variable, even if their names differ
// only in punctuation. The test also checks that the client_id placeholder uses
// Entra's wording only for Azure credentials.
func TestEntryNamesTheSourcesOwnSecret(t *testing.T) {
	meta := everyMethod()
	seen := map[string]string{}
	for _, name := range []string{"prod-eu", "prod.eu", "prod_eu", "PROD-EU"} {
		entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
			Name: name, Settings: map[string]string{"tenant_id": "1"},
			CredentialType: scanconfig.TypeClientSecret,
		}, meta)
		if err != nil {
			t.Fatalf("RenderEntry(%q): %v", name, err)
		}
		match := secretVariable.FindStringSubmatch(entry.Text)
		if match == nil || !strings.HasPrefix(match[1], "ILUNE_PROD_EU_") ||
			!strings.Contains(entry.Text, `client_id: "<application (client) ID>"`) {
			t.Fatalf("RenderEntry(%q) =\n%s\nwant its own ILUNE_PROD_EU_ variable", name, entry.Text)
		}
		if other, taken := seen[match[1]]; taken {
			t.Errorf("%q and %q both read %s", name, other, match[1])
		}
		seen[match[1]] = name
	}
	entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
		Name: "prod-eu", Settings: map[string]string{"tenant_id": "1"},
		CredentialType: scanconfig.TypeOAuth2ClientCredentials,
	}, meta)
	if err != nil {
		t.Fatalf("RenderEntry(oauth2): %v", err)
	}
	if !strings.Contains(entry.Text, `client_id: "<client id>"`) {
		t.Errorf("oauth2 entry =\n%s\nwant the generic client ID placeholder", entry.Text)
	}
}

func TestPlaceholderThroughAnAliasIsRefusedAtSignIn(t *testing.T) {
	meta := everyMethod()
	content := "sources:\n" +
		"  first:\n    integration: every\n    hosts: [a.example.com]\n" +
		"    settings: {tenant_id: \"1\"}\n    env: production\n" +
		"    credential: {type: client_secret, client_id: &id \"<client id>\", secret_env: A}\n" +
		"  second:\n    integration: every\n    hosts: [b.example.com]\n" +
		"    settings: {tenant_id: \"2\"}\n    env: production\n" +
		"    credential: {type: client_secret, client_id: *id, secret_env: B}\n"
	opts := scanconfig.Options{Integrations: map[string]sdk.Metadata{meta.ID: meta}}
	file, _, err := scanconfig.Parse("ilune.yaml", []byte(content), opts)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	_, err = file.Sources["second"].Signer(meta.SignIn, nil)
	if err == nil || !strings.Contains(err.Error(), "still holds a placeholder") {
		t.Errorf("Signer through an alias: error = %v, want the placeholder refused", err)
	}
}

// GitHub Enterprise uses the same address for its API and for signing in.
func TestEntryCopiesTheSharedAPIAddress(t *testing.T) {
	meta := everyMethod()
	meta.Config = append(meta.Config, sdk.ConfigField{Name: "api_url"})
	entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
		Name: "ghe", CredentialType: scanconfig.TypeGitHubApp,
		Settings: map[string]string{"tenant_id": "1", "api_url": "https://ghe.example.com/api/v3"},
	}, meta)
	if err != nil {
		t.Fatalf("RenderEntry: %v", err)
	}
	if !strings.Contains(entry.Text, "    api_url: \"https://ghe.example.com/api/v3\"\n") {
		t.Errorf("entry =\n%s\nwant the credential's api_url set", entry.Text)
	}
}

// A managed identity's client ID is optional, so it has no placeholder. A given
// one is still written.
func TestEntryWritesAGivenOptionalValue(t *testing.T) {
	entry, err := scanconfig.RenderEntry(scanconfig.EntrySource{
		Name: "prod", Settings: map[string]string{"tenant_id": "1"},
		CredentialType: scanconfig.TypeManagedIdentity,
		ClientID:       "0f8fad5b-d9cb-469f-a165-70867728950e",
	}, everyMethod())
	if err != nil {
		t.Fatalf("RenderEntry: %v", err)
	}
	if !strings.Contains(entry.Text, `client_id: "0f8fad5b-d9cb-469f-a165-70867728950e"`) ||
		entry.SecretEnv != "" {
		t.Errorf("entry =\n%s\nwant the client ID written and no secret variable", entry.Text)
	}
}
