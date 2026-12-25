package scanconfig_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/scanconfig"
)

// secretMarker stands for a secret in the wrong place. No message may show it.
const secretMarker = "SECRET-VALUE-MUST-NEVER-APPEAR"

// parse returns every problem as line:column: severity: message.
func parse(t *testing.T, content string, env map[string]string) ([]string, error) {
	t.Helper()
	opts := options()
	opts.LookupEnv = func(name string) (string, bool) {
		value, set := env[name]
		return value, set
	}
	_, problems, err := scanconfig.Parse("ilune.yaml", []byte(content), opts)
	lines := make([]string, 0, len(problems))
	for _, problem := range problems {
		lines = append(lines, strings.TrimPrefix(problem.At("ilune.yaml"), "ilune.yaml:"))
	}
	return lines, err
}

// wantProblems checks that problems holds each wanted line, in order.
func wantProblems(t *testing.T, problems []string, want ...string) {
	t.Helper()
	got := strings.Join(problems, "\n")
	position := 0
	for _, line := range want {
		index := strings.Index(got[position:], line)
		if index < 0 {
			t.Errorf("problems lack %q, in order:\n%s", line, got)
			return
		}
		position += index + len(line)
	}
}

func TestEveryProblemIsReportedWithItsPosition(t *testing.T) {
	problems, err := parse(t, `sources:
  prod-entra:
    integration: "entra"
    credentail:
      type: "azure_cli"
    hosts: ["graph.microsoft.com"]
  vault:
    integration: "vualt"
    credential: {type: "vault_token", secret_env: "VAULT_TOKEN"}
    hosts: ["vault.example.com"]
    env: "qa"
`, nil)
	if err == nil {
		t.Fatal("Parse accepted an invalid file")
	}
	wantProblems(t, problems,
		"2:3: error: sources.prod-entra needs credential: how Ilune signs in",
		"2:3: warning: sources.prod-entra has no env",
		`4:5: error: sources.prod-entra has no key "credentail"; did you mean "credential"?`,
		`8:18: error: sources.vault.integration "vualt" is not an integration; did you mean "vault"?`,
		`11:10: error: sources.vault.env "qa" is not an environment`,
	)
}

func TestVariablesAreReplacedOutsideCredentials(t *testing.T) {
	content := `sources:
  p:
    integration: "x"
    credential: {type: "azure_cli"}
    hosts: ["${HOST}"]
    settings: {tenant_id: "${TENANT}-${REGION}"}
    env: "${ENV}"
`
	env := map[string]string{
		"HOST": "graph.microsoft.com", "TENANT": "1111", "REGION": "eu", "ENV": "dev",
	}
	opts := options()
	opts.LookupEnv = func(name string) (string, bool) {
		value, set := env[name]
		return value, set
	}
	file, _, err := scanconfig.Parse("ilune.yaml", []byte(content), opts)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := file.Sources["p"]
	if got.Hosts[0] != "graph.microsoft.com" || got.Settings["tenant_id"] != "1111-eu" ||
		got.Env != "development" {
		t.Errorf("source = %+v, want the variables replaced and dev stored as development", got)
	}
}

func TestVariableProblems(t *testing.T) {
	entry := func(line string) string {
		return "sources:\n  p:\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" + line
	}
	azureCLI := "    credential: {type: \"azure_cli\"}\n"
	tests := map[string]struct {
		content string
		env     map[string]string
		want    string
	}{
		"unset": {
			entry(azureCLI + "    settings: {tenant_id: \"${TENANT}\"}\n"), nil,
			"settings.tenant_id uses ${TENANT}, but the environment variable TENANT is not set",
		},
		"set but empty": {
			entry(azureCLI + "    settings: {tenant_id: \"${TENANT}\"}\n"),
			map[string]string{"TENANT": ""},
			"settings.tenant_id is empty once",
		},
		"not closed": {
			entry(azureCLI + "    settings: {tenant_id: \"${TENANT\"}\n"), nil,
			"settings.tenant_id has a ${ without a closing }",
		},
		"not a name": {
			entry(azureCLI + "    settings: {tenant_id: \"${1-TENANT}\"}\n"), nil,
			"${1-TENANT} is not an environment variable name",
		},
		"inside a credential": {
			entry("    credential: {type: \"client_secret\", client_id: \"${ID}\", " +
				"secret_env: \"S\"}\n"),
			map[string]string{"ID": "x"},
			"credential.client_id cannot use ${...}",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			problems, err := parse(t, tt.content, tt.env)
			if err == nil {
				t.Fatal("Parse accepted the file")
			}
			wantProblems(t, problems, tt.want)
		})
	}
}

// Signing in would work with a domain name. But entra and azure use the tenant
// ID in their identity keys, so the keys would never match.
func TestTenantIDMustBeAGUID(t *testing.T) {
	source := func(integration, tenant string) string {
		return "sources:\n  p:\n    integration: \"" + integration + "\"\n" +
			"    credential: {type: \"azure_cli\"}\n    hosts: [\"a.example\"]\n" +
			"    settings: {tenant_id: \"" + tenant + "\"}\n    env: \"dev\"\n"
	}
	const refused = "must be the tenant ID, a GUID such as"
	tests := map[string]struct {
		integration, tenant string
		env                 map[string]string
		want                string
	}{
		"entra domain name": {"entra", "contoso.onmicrosoft.com", nil, refused},
		"azure domain name": {"azure", "contoso.onmicrosoft.com", nil, refused},
		"malformed GUID":    {"entra", "aaaaaaaa-1111-4bcd-8ef0-11111111111", nil, refused},
		"GUID with braces":  {"azure", "{aaaaaaaa-1111-4bcd-8ef0-111111111111}", nil, refused},
		"empty":             {"entra", "", nil, "has no value"},
		"secret from a variable": {
			"entra", "${TENANT}", map[string]string{"TENANT": secretMarker}, refused,
		},
		"placeholder":          {"azure", "<tenant ID>", nil, ""},
		"lower case":           {"entra", "aaaaaaaa-1111-4bcd-8ef0-111111111111", nil, ""},
		"upper case":           {"azure", "AAAAAAAA-1111-4BCD-8EF0-111111111111", nil, ""},
		"another integration":  {"x", "contoso.onmicrosoft.com", nil, ""},
		"GUID from a variable": {"azure", "${TENANT}", map[string]string{"TENANT": testGUID}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			problems, err := parse(t, source(tt.integration, tt.tenant), tt.env)
			if strings.Contains(strings.Join(problems, "\n"), secretMarker) {
				t.Errorf("a problem repeats the value a variable gave:\n%s", problems)
			}
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Parse refused a tenant ID: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Parse accepted the file")
			}
			wantProblems(t, problems, "error: sources.p.settings.tenant_id", tt.want)
		})
	}
}

const testGUID = "11111111-1111-1111-1111-111111111111"

// The azure connector refuses these too, but only during a check or a scan.
// ilune validate reports them earlier.
func TestSubscriptionsMustBeGUIDs(t *testing.T) {
	source := func(integration, subscriptions string) string {
		return "sources:\n  p:\n    integration: \"" + integration + "\"\n" +
			"    credential: {type: \"azure_cli\"}\n    hosts: [\"a.example\"]\n" +
			"    settings: {tenant_id: \"" + testGUID + "\", subscriptions: \"" +
			subscriptions + "\"}\n    env: \"dev\"\n"
	}
	const other = "AAAAAAAA-1111-4BCD-8EF0-111111111111"
	tests := map[string]struct {
		integration, subscriptions string
		env                        map[string]string
		want                       string
	}{
		"one not a GUID": {
			"azure", "sub-one", nil,
			` lists "sub-one", which is not a subscription ID`,
		},
		"second not a GUID": {"azure", testGUID + ", also bad", nil, `lists "also bad"`},
		"semicolons": {
			"azure", testGUID + "; " + testGUID, nil,
			" must separate subscription IDs with commas, not semicolons",
		},
		"secret from a variable": {
			"azure", "${SUBS}",
			map[string]string{"SUBS": secretMarker},
			"holds an item that is not a subscription ID; the value is not shown",
		},
		"empty":                {"azure", "", nil, "has no value"},
		"placeholder":          {"azure", "<ID>, <ID>", nil, ""},
		"placeholder and GUID": {"azure", testGUID + ", <ID>", nil, ""},
		"placeholders around a bad item": {
			"azure", "<ID>, not-a-guid, <ID>", nil, ` lists "not-a-guid"`,
		},
		"GUIDs with spaces":     {"azure", " " + testGUID + " ,  " + other + " ", nil, ""},
		"trailing comma":        {"azure", testGUID + ",", nil, ""},
		"another integration":   {"x", "sub-one", nil, ""},
		"GUIDs from a variable": {"azure", "${SUBS}", map[string]string{"SUBS": testGUID}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			problems, err := parse(t, source(tt.integration, tt.subscriptions), tt.env)
			if strings.Contains(strings.Join(problems, "\n"), secretMarker) {
				t.Errorf("a problem repeats the value a variable gave:\n%s", problems)
			}
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Parse refused the subscriptions: %v", err)
				}
				warned := strings.Contains(strings.Join(problems, "\n"),
					"warning: sources.p.settings.subscriptions still holds a placeholder")
				if wantWarning := strings.Contains(tt.subscriptions, "<"); warned != wantWarning {
					t.Errorf("placeholder warning = %t, want %t:\n%s", warned, wantWarning, problems)
				}
				return
			}
			if err == nil {
				t.Fatal("Parse accepted the file")
			}
			wantProblems(t, problems, "error: sources.p.settings.subscriptions", tt.want)
		})
	}
}

func TestSecretsWrittenIntoTheFileAreNeverRepeated(t *testing.T) {
	tests := map[string]string{
		"server token": "server:\n  url: \"https://ilune.example.com\"\n  token: \"" +
			secretMarker + "\"\nsources: {}\n",
		"secret_env holding the secret": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"bearer_token\", " +
			"secret_env: \"" + secretMarker + "-x\"}\n",
		"token_env holding the token": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"vault_jwt\", role: \"r\", " +
			"token_env: \"" + secretMarker + "-x\"}\n",
		"server address with a password": "server:\n  url: \"https://u:" + secretMarker +
			"@ilune.example.com\"\n  token: \"${T}\"\nsources: {}\n",
		"token_url with a password": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"oauth2_client_credentials\", " +
			"token_url: \"https://u:" + secretMarker + "@idp.example/t\", client_id: \"c\", " +
			"secret_env: \"S\"}\n",
		"token_url whose password holds a ?": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"oauth2_password\", " +
			"token_url: \"https://alice:1234?" + secretMarker + "@idp.example/t\", " +
			"username: \"u\", secret_env: \"S\"}\n",
		"scheme-less token_url with a password": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"oauth2_password\", " +
			"token_url: \"u:" + secretMarker + "@idp.example\", username: \"u\", " +
			"secret_env: \"S\"}\n",
		"plain-http token_url with a password": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"oauth2_password\", " +
			"token_url: \"http://u:" + secretMarker + "@idp.example/t\", username: \"u\", " +
			"secret_env: \"S\"}\n",
		"unquoted number in a credential": "sources:\n  p:\n    integration: \"x\"\n" +
			"    hosts: [\"a.example\"]\n    credential: {type: \"vault_approle\", " +
			"role_id: \"r\", secret_env: 12345}\n",
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			problems, err := parse(t, content, map[string]string{"T": "t"})
			if err == nil {
				t.Fatal("Parse accepted the file")
			}
			for _, problem := range problems {
				if strings.Contains(problem, secretMarker) || strings.Contains(problem, "12345") {
					t.Errorf("a message repeats the value: %s", problem)
				}
			}
		})
	}
}

func TestServerProblems(t *testing.T) {
	server := func(url, token string) string {
		return fmt.Sprintf("server:\n  url: %q\n  token: %q\n", url, token) +
			"sources:\n  p:\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" +
			"    credential: {type: \"azure_cli\"}\n    env: \"dev\"\n"
	}
	env := map[string]string{"ILUNE_TOKEN": "t"}
	for _, valid := range []string{
		"https://ilune.example.com", "http://localhost:8080", "http://127.0.0.1:8080",
		"http://[::1]:8080", "https://ilune.example.com/ilune",
	} {
		if problems, err := parse(t, server(valid, "${ILUNE_TOKEN}"), env); err != nil {
			t.Errorf("server.url %s refused: %v", valid, problems)
		}
	}
	for url, want := range map[string]string{
		"http://ilune.example.com":       "must be https, except to this machine",
		"ilune.example.com":              "is not a URL",
		"https://ilune.example.com/?x=1": "must not have a query or fragment",
		"https://:8443":                  "is not a URL",
		"https://alice:1234/x@ilune.example.com": "(not shown, as it may hold a password) " +
			"must not hold an @",
	} {
		problems, err := parse(t, server(url, "${ILUNE_TOKEN}"), env)
		if err == nil {
			t.Errorf("server.url %s accepted", url)
			continue
		}
		wantProblems(t, problems, "server.url "+want)
	}
	// ilune scan does not send the token, so it works without the variable.
	unset := server("https://ilune.example.com", "${ILUNE_TOKEN}")
	if problems, err := parse(t, unset, nil); err != nil {
		t.Errorf("an unset token variable was refused: %v", problems)
	}
}

func TestOneSourceOneEntry(t *testing.T) {
	entry := func(key, name string) string {
		text := "  " + key + ":\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" +
			"    credential: {type: \"azure_cli\"}\n    env: \"dev\"\n"
		if name != "" {
			text += "    name: \"" + name + "\"\n"
		}
		return text
	}
	tests := map[string]struct{ content, want string }{
		"key set twice": {
			"sources:\n" + entry("a", "") + entry("a", ""),
			"7:3: error: sources.a is set twice; the first is on line 2",
		},
		"name of another key": {
			"sources:\n" + entry("a", "") + entry("b", "a"),
			`sources.b and sources.a (line 2) are both the source "a" in Ilune`,
		},
		"reserved key": {"sources:\n" + entry("all", ""), `a source cannot be called "all"`},
		"keys differing only in case": {
			"sources:\n" + entry("prod", "") + entry("Prod", "Production"),
			"sources.Prod and sources.prod differ only in case",
		},
		"key unusable as a file name": {
			"sources:\n" + entry("prod/entra", ""), `source "prod/entra" must start with a letter`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			problems, err := parse(t, tt.content, nil)
			if err == nil {
				t.Fatal("Parse accepted the file")
			}
			wantProblems(t, problems, tt.want)
		})
	}
}

// Warnings do not make the file invalid.
func TestWarnings(t *testing.T) {
	problems, err := parse(t, `sources:
  p:
    integration: "x"
    hosts: ["a.example"]
    credential: {type: "azure_cli"}
    settings: {tenant_id: 0123, account: on}
`, nil)
	if err != nil {
		t.Fatalf("Parse refused a file with only warnings: %v", err)
	}
	wantProblems(t, problems,
		"2:3: warning: sources.p has no env",
		`6:27: warning: sources.p.settings.tenant_id is not quoted, and YAML may read 0123 `+
			`as something other than text; write it as "0123"`,
		`6:42: warning: sources.p.settings.account is not quoted`,
	)
}

func TestFileShapeProblems(t *testing.T) {
	tests := map[string]struct{ content, want string }{
		"empty":             {"", "1:1: error: the file is empty"},
		"only a comment":    {"# nothing yet\n", "the file is empty"},
		"syntax":            {"sources:\n  p: [\n", "2: error: YAML syntax:"},
		"two documents":     {"sources: {}\n---\nsources: {}\n", "more than one YAML document"},
		"not a mapping":     {"- sources\n", "the file must be a mapping"},
		"no sources":        {"server: {}\n", "the file needs sources"},
		"sources as a list": {"sources: [a]\n", "sources must be a mapping"},
		"hosts as text": {
			"sources:\n  p:\n    integration: \"x\"\n    hosts: \"a.example\"\n" +
				"    credential: {type: \"azure_cli\"}\n",
			"sources.p.hosts must be a list",
		},
		"empty value": {
			"sources:\n  p:\n    integration:\n    hosts: [\"a.example\"]\n" +
				"    credential: {type: \"azure_cli\"}\n",
			"sources.p.integration has no value",
		},
		"credential type missing": {
			"sources:\n  p:\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" +
				"    credential: {client_id: \"c\"}\n",
			"sources.p.credential needs type",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			problems, err := parse(t, tt.content, nil)
			if err == nil {
				t.Fatal("Parse accepted the file")
			}
			wantProblems(t, problems, tt.want)
		})
	}
}

// Entries can use a YAML alias to share hosts.
func TestAnchorsAreFollowed(t *testing.T) {
	problems, err := parse(t, `sources:
  a:
    integration: "x"
    hosts: &hosts ["a.example", "*.b.example"]
    credential: {type: "azure_cli"}
    env: "dev"
  b:
    integration: "x"
    hosts: *hosts
    credential: {type: "azure_cli"}
    env: "dev"
`, nil)
	if err != nil || len(problems) != 0 {
		t.Errorf("Parse = %v, %v; want the alias followed", problems, err)
	}
}

// Some tools end a file with "---". It does not start a second document.
func TestATrailingDocumentMarkerIsAllowed(t *testing.T) {
	content := "sources:\n  p:\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" +
		"    credential: {type: \"azure_cli\"}\n    env: \"dev\"\n---\n"
	if problems, err := parse(t, content, nil); err != nil {
		t.Errorf("Parse = %v, %v; want the trailing marker allowed", problems, err)
	}
}

// A control plane in Docker Compose needs plain http. A wrong value must be
// refused, never read as false.
func TestServerPlainHTTP(t *testing.T) {
	file := func(plain string) string {
		return "server:\n  url: \"http://ilune-server:8080\"\n  token: \"${ILUNE_TOKEN}\"\n" +
			plain + "sources:\n  p:\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" +
			"    credential: {type: \"azure_cli\"}\n    env: \"dev\"\n"
	}
	env := map[string]string{"ILUNE_TOKEN": "t"}
	opts := options()
	opts.LookupEnv = func(name string) (string, bool) { value, set := env[name]; return value, set }
	parsed, problems, err := scanconfig.Parse("ilune.yaml", []byte(file("  plain_http: true\n")), opts)
	if err != nil || parsed.Server == nil || !parsed.Server.PlainHTTP {
		t.Fatalf("plain_http true: %+v, %v, %v", parsed.Server, problems, err)
	}
	for plain, want := range map[string]string{
		"":                                "must be https, except to this machine",
		"  plain_http: false\n":           "must be https, except to this machine",
		"  plain_http: \"true\"\n":        "server.plain_http must be true or false, unquoted",
		"  plain_http: yes\n":             "server.plain_http must be true or false, unquoted",
		"  plain_http: True\n":            "server.plain_http must be true or false, unquoted",
		"  plain_http: !!bool \"true\"\n": "server.plain_http must be true or false, unquoted",
	} {
		problems, err := parse(t, file(plain), env)
		if err == nil {
			t.Errorf("%q accepted", plain)
			continue
		}
		wantProblems(t, problems, want)
	}
}

// If plain_http cannot be read, a second error about the url's scheme would
// only be a guess.
func TestServerPlainHTTPOneError(t *testing.T) {
	content := "server:\n  url: \"http://ilune-server:8080\"\n  token: \"${ILUNE_TOKEN}\"\n" +
		"  plain_http: True\nsources:\n  p:\n    integration: \"x\"\n    hosts: [\"a.example\"]\n" +
		"    credential: {type: \"azure_cli\"}\n    env: \"dev\"\n"
	problems, err := parse(t, content, map[string]string{"ILUNE_TOKEN": "t"})
	if err == nil || strings.Contains(strings.Join(problems, "\n"), "server.url") {
		t.Errorf("problems = %v; want only plain_http's", problems)
	}
}
