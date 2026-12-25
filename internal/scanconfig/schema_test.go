package scanconfig_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/internal/scanconfig"
)

func compileSchema(tb testing.TB) *jsonschema.Schema {
	tb.Helper()
	data, err := scanconfig.Schema(integrations)
	if err != nil {
		tb.Fatalf("Schema: %v", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		tb.Fatalf("read the schema: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("ilune.schema.json", doc); err != nil {
		tb.Fatalf("add the schema: %v", err)
	}
	schema, err := compiler.Compile("ilune.schema.json")
	if err != nil {
		tb.Fatalf("compile the schema: %v", err)
	}
	return schema
}

// schemaAccepts reports whether the schema accepts a YAML file, as an editor
// would.
func schemaAccepts(t *testing.T, schema *jsonschema.Schema, content string) bool {
	t.Helper()
	var value any
	if err := yaml.Unmarshal([]byte(content), &value); err != nil {
		t.Fatalf("read the fixture: %v", err)
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("convert the fixture: %v", err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("read the converted fixture: %v", err)
	}
	return schema.Validate(instance) == nil
}

const schemaFixtureBase = `server:
  url: "https://ilune.example.com"
  token: "${ILUNE_TOKEN}"
sources:
  prod-entra:
    integration: "entra"
    name: "Contoso tenant"
    credential:
      type: "workload_identity"
      client_id: "11111111-2222-3333-4444-555555555555"
      token_env: "ENTRA_ID_TOKEN"
    hosts: ["graph.microsoft.com", "*.vault.azure.net"]
    settings:
      tenant_id: "${ENTRA_TENANT_ID}"
    env: "prod"
  vault:
    integration: "vault"
    credential: {type: "vault_approle", role_id: "ilune", secret_env: "VAULT_SECRET_ID"}
    hosts: ["vault.example.com"]
    settings: {address: "https://vault.example.com:8200"}
    env: "${VAULT_ENV}"
`

// The schema uses the same declarations as ilune validate, so they must agree on
// every rule that the schema can express.
func TestSchemaAndValidateAgree(t *testing.T) {
	schema := compileSchema(t)
	_, allSources, _ := strings.Cut(schemaFixtureBase, "sources:\n")
	env := map[string]string{
		"ILUNE_TOKEN": "t", "ENTRA_TENANT_ID": testGUID, "VAULT_ENV": "staging",
	}
	tests := map[string]struct {
		old, new string
		valid    bool
	}{
		"valid":                      {"", "", true},
		"unquoted number setting":    {`"https://vault.example.com:8200"`, "1234", true},
		"unquoted number credential": {`"11111111-2222-3333-4444-555555555555"`, "12345", true},
		"unquoted secret_env":        {`"VAULT_SECRET_ID"`, "12345", false},
		"unquoted boolean setting":   {`"https://vault.example.com:8200"`, "true", true},
		"tenant ID in upper case": {
			`"${ENTRA_TENANT_ID}"`, `"AAAAAAAA-1111-4BCD-8EF0-111111111111"`, true,
		},
		"tenant domain name":          {`"${ENTRA_TENANT_ID}"`, `"contoso.onmicrosoft.com"`, false},
		"tenant ID as a number":       {`"${ENTRA_TENANT_ID}"`, "1234", false},
		"unquoted boolean secret_env": {`"VAULT_SECRET_ID"`, "true", true},
		"unquoted digit host":         {`["vault.example.com"]`, "[123]", true},
		"unknown key":                 {"    env: \"prod\"", "    environment: \"prod\"", false},
		"no integration":              {"    integration: \"entra\"\n", "", false},
		"unknown integration":         {`"entra"`, `"entraid"`, false},
		"credential type not for it":  {`"vault_approle", role_id: "ilune"`, `"azure_cli"`, false},
		"unknown credential setting":  {`role_id: "ilune"`, `role_id: "ilune", role: "r"`, false},
		"credential setting missing":  {`role_id: "ilune", `, "", false},
		"credential ${VAR}":           {`"VAULT_SECRET_ID"`, `"${VAULT_SECRET_ID}"`, false},
		"secret_env not a name":       {`"VAULT_SECRET_ID"`, `"hvs.x"`, false},
		"token from both": {
			`token_env: "ENTRA_ID_TOKEN"`, "token_env: \"ENTRA_ID_TOKEN\"\n      token_file: \"/t\"",
			false,
		},
		"token from neither":   {`      token_env: "ENTRA_ID_TOKEN"` + "\n", "", false},
		"no hosts":             {`["vault.example.com"]`, "[]", false},
		"host with a scheme":   {`["vault.example.com"]`, `["https://vault.example.com"]`, false},
		"reserved key":         {"  vault:", "  all:", false},
		"key with a slash":     {"  vault:", "  team/vault:", false},
		"literal server token": {`"${ILUNE_TOKEN}"`, `"ilune_token"`, false},
		"setting missing":      {`{address: "https://vault.example.com:8200"}`, "{}", false},
		"unknown setting":      {`{address:`, `{addresss:`, false},
		"unknown environment":  {`"prod"`, `"qa"`, false},
		"no sources":           {"sources:\n" + allSources, "sources: {}\n", false},
		"empty integration":    {`integration: "vault"`, `integration: ""`, false},
		"credential not mapping": {
			`{type: "vault_approle", role_id: "ilune", secret_env: "VAULT_SECRET_ID"}`, `"x"`, false,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			content := schemaFixtureBase
			if tt.old != "" {
				if !strings.Contains(content, tt.old) {
					t.Fatalf("the fixture has no %q", tt.old)
				}
				content = strings.Replace(content, tt.old, tt.new, 1)
			}
			_, err := parse(t, content, env)
			if validated := err == nil; validated != tt.valid {
				t.Errorf("ilune validate says valid = %v, want %v: %v", validated, tt.valid, err)
			}
			if accepted := schemaAccepts(t, schema, content); accepted != tt.valid {
				t.Errorf("the schema says valid = %v, want %v", accepted, tt.valid)
			}
		})
	}
}

func TestSchemaDescribesEverySetting(t *testing.T) {
	data, err := scanconfig.Schema(integrations)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	for name, def := range schema.Defs {
		if !strings.HasPrefix(name, "credential-type-") {
			continue
		}
		for setting, property := range def.Properties {
			if property.Description == "" {
				t.Errorf("%s.%s has no description", name, setting)
			}
		}
	}
}

// This catches a field that was renamed in its declaration but not in the
// schema generator.
func TestSchemaDescribesTheFileKeys(t *testing.T) {
	data, err := scanconfig.Schema(integrations)
	if err != nil {
		t.Fatal(err)
	}
	type properties map[string]struct {
		Description string     `json:"description"`
		Properties  properties `json:"properties"`
	}
	var schema struct {
		Properties properties `json:"properties"`
		Defs       struct {
			Source struct {
				Properties properties `json:"properties"`
			} `json:"source"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	for name, all := range map[string]properties{
		"file":   schema.Properties,
		"server": schema.Properties["server"].Properties,
		"source": schema.Defs.Source.Properties,
	} {
		if len(all) == 0 {
			t.Errorf("the schema declares no keys for the %s", name)
		}
		for key, property := range all {
			if property.Description == "" {
				t.Errorf("%s key %s has no description", name, key)
			}
		}
	}
}
