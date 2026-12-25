// Package docscheck_test checks that each connector's page gives the
// permissions that the connector needs, no more and no less. Finished
// connectors have their page in docs/connect. Others have
// connectors/<name>/SETUP.md.
package docscheck_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/connectors/akeyless"
	"github.com/ilunesec/ilune/connectors/aws"
	"github.com/ilunesec/ilune/connectors/azure"
	"github.com/ilunesec/ilune/connectors/conjur"
	"github.com/ilunesec/ilune/connectors/delinea"
	"github.com/ilunesec/ilune/connectors/entra"
	"github.com/ilunesec/ilune/connectors/gcp"
	"github.com/ilunesec/ilune/connectors/github"
	"github.com/ilunesec/ilune/connectors/gitlab"
	"github.com/ilunesec/ilune/connectors/kubernetes"
	"github.com/ilunesec/ilune/connectors/vault"
	"github.com/ilunesec/ilune/sdk"
)

func connectPage(name string) string {
	return filepath.Join("..", "..", "docs", "connect", name)
}

// setupPage is the page of an unfinished connector. It is not published, but is
// still checked.
func setupPage(connector string) string {
	return filepath.Join("..", "..", "connectors", connector, "SETUP")
}

func docsSection(t *testing.T, page string) string {
	t.Helper()
	path := page + ".md"
	data, err := os.ReadFile(path) //nolint:gosec // G304: a fixed page in the repository.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func codeBlocks(t *testing.T, page, language string) []string {
	t.Helper()
	var blocks []string
	rest := docsSection(t, page)
	for {
		_, after, found := strings.Cut(rest, "```"+language+"\n")
		if !found {
			return blocks
		}
		block, tail, _ := strings.Cut(after, "```")
		blocks = append(blocks, block)
		rest = tail
	}
}

// onlyUnitRows fails for a row of the "| Area | Need |" table that no unit
// needs. Rows marked extra pass if extras is true.
func onlyUnitRows(t *testing.T, page string, units []sdk.UnitKind, extras bool) {
	t.Helper()
	declared := map[string]bool{}
	for _, unit := range units {
		declared[unit.ID] = true
	}
	_, table, found := strings.Cut(docsSection(t, page), "\n| Area | Need |")
	if !found {
		t.Fatalf("the %s page has no permission table", page)
	}
	table, _, _ = strings.Cut(table, "\n\n")
	for line := range strings.Lines(table) {
		name, ok := strings.CutPrefix(line, "| `")
		if !ok {
			continue
		}
		name, _, _ = strings.Cut(name, "`")
		if !declared[name] && (!extras || !strings.Contains(line, "| extra |")) {
			t.Errorf("the %s page has a permission row for %s, which is not a unit", page, name)
		}
	}
}

func TestEntraDocsMatchTheConnector(t *testing.T) {
	section := docsSection(t, connectPage("entra"))
	units := entra.New().Metadata().Units
	for _, unit := range units {
		line := tableRow(section, unit.ID)
		if line == "" {
			t.Errorf("the docs have no row for %s", unit.ID)
			continue
		}
		need := map[bool]string{true: "required", false: "optional"}[unit.Required]
		if !strings.Contains(line, "| "+need+" |") {
			t.Errorf("the docs row for %s does not say %s", unit.ID, need)
		}
		for _, permission := range unit.Permissions {
			if !strings.Contains(line, "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	onlyUnitRows(t, connectPage("entra"), units, true)
}

func tableRow(section, unit string) string {
	for line := range strings.Lines(section) {
		if strings.HasPrefix(line, "| `"+unit+"` |") {
			return line
		}
	}
	return ""
}

type policyRule struct {
	path         string
	capabilities []string
}

var policyLine = regexp.MustCompile(`^path "([^"]+)"\s*\{\s*capabilities\s*=\s*\[([^\]]*)\]\s*\}$`)

func policyRules(t *testing.T, text string) []policyRule {
	t.Helper()
	var rules []policyRule
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		match := policyLine.FindStringSubmatch(line)
		if match == nil {
			t.Fatalf("policy line %q is not one path with its capabilities", line)
		}
		var capabilities []string
		for capability := range strings.SplitSeq(match[2], ",") {
			capabilities = append(capabilities, strings.Trim(strings.TrimSpace(capability), `"`))
		}
		rules = append(rules, policyRule{path: match[1], capabilities: capabilities})
	}
	return rules
}

// matches reports whether a Vault policy path covers a request path. "+"
// matches one segment and a final "*" matches the rest.
func matches(policy, request string) bool {
	glob := strings.HasSuffix(policy, "*")
	policySegments := strings.Split(strings.TrimSuffix(policy, "*"), "/")
	requestSegments := strings.Split(request, "/")
	if len(requestSegments) < len(policySegments) ||
		!glob && len(requestSegments) != len(policySegments) {
		return false
	}
	last := len(policySegments) - 1
	for i, segment := range policySegments {
		switch {
		case segment == "+":
		case i == last && glob:
			if !strings.HasPrefix(strings.Join(requestSegments[i:], "/"), segment) {
				return false
			}
		case segment != requestSegments[i]:
			return false
		}
	}
	return true
}

func TestVaultPathMatching(t *testing.T) {
	for _, tt := range []struct {
		policy, request string
		want            bool
	}{
		{"sys/auth", "sys/auth", true},
		{"sys/auth", "sys/auth/x", false},
		{"auth/+/role", "auth/approle/role", true},
		{"auth/+/role", "auth/approle/role/x", false},
		{"auth/+/role/*", "auth/approle/role", false},
		{"auth/+/role/*", "auth/approle/role/ci", true},
		{"auth/+/role/*", "auth/approle/role/ci/secret-id", true},
		{"auth/+/config", "auth/a/b/config", false},
		{"auth/app*", "auth/approle/role", true},
	} {
		if got := matches(tt.policy, tt.request); got != tt.want {
			t.Errorf("matches(%q, %q) = %v, want %v", tt.policy, tt.request, got, tt.want)
		}
	}
}

// vaultNeeds maps the declared permissions, such as "read on
// auth/{mount}/role/*", to a capability and an example path. Secrets paths use
// the KV version 2 engine in the page's policy.
func vaultNeeds(t *testing.T) map[string]string {
	t.Helper()
	example := strings.NewReplacer(
		"auth/{mount}", "auth/approle", "{mount}", "secret", "+", "role1", "*", "role2")
	needs := map[string]string{}
	for _, unit := range vault.New().Metadata().Units {
		for _, permission := range unit.Permissions {
			capability, path, ok := strings.Cut(permission, " on ")
			if !ok {
				t.Fatalf("permission %q is not of the form <capability> on <path>", permission)
			}
			needs[capability+" "+example.Replace(path)] = permission
		}
	}
	return needs
}

func TestVaultPolicyGrantsExactlyWhatTheConnectorNeeds(t *testing.T) {
	blocks := codeBlocks(t, setupPage("vault"), "hcl")
	if len(blocks) != 1 {
		t.Fatalf("the Vault page shows %d policies, want 1", len(blocks))
	}
	rules := policyRules(t, blocks[0])
	used := map[string]bool{}
	for need, permission := range vaultNeeds(t) {
		capability, path, _ := strings.Cut(need, " ")
		granted := false
		for _, rule := range rules {
			if matches(rule.path, path) && slices.Contains(rule.capabilities, capability) {
				granted, used[rule.path] = true, true
			}
		}
		if !granted {
			t.Errorf("the policy does not grant %q", permission)
		}
	}
	for _, rule := range rules {
		if !used[rule.path] {
			t.Errorf("the policy grants %s, which the connector does not need", rule.path)
		}
		// A KV version 1 engine keeps values where KV version 2 keeps metadata,
		// so the policy must name each KV version 2 engine.
		if matches(rule.path, "kv1/metadata/db-password") {
			t.Errorf("the policy grants %s, which reads KV version 1 values", rule.path)
		}
	}
}

func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func TestAzureDocsMatchTheConnector(t *testing.T) {
	section := docsSection(t, connectPage("azure"))
	for _, unit := range azure.New().Metadata().Units {
		line := tableRow(section, unit.ID)
		need := map[bool]string{true: "required", false: "optional"}[unit.Required]
		if line == "" || !strings.Contains(line, "| "+need+" |") {
			t.Errorf("the docs row for %s is missing or does not say %s", unit.ID, need)
			continue
		}
		for _, permission := range unit.Permissions {
			if name := permissionName(permission); !strings.Contains(line, "`"+name+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, name)
			}
		}
	}
}

// permissionName removes the explanation from a Key Vault permission: "Key
// Vault Reader (RBAC vaults)" becomes "Key Vault Reader".
func permissionName(permission string) string {
	name, _, _ := strings.Cut(permission, " (")
	if first, _, _ := strings.Cut(name, " "); strings.Contains(first, "/") {
		return first
	}
	return name
}

type clusterRoleRule struct {
	Resources     []string `yaml:"resources"`
	ResourceNames []string `yaml:"resourceNames"`
	Verbs         []string `yaml:"verbs"`
}

func clusterRoles(t *testing.T) map[string][]clusterRoleRule {
	t.Helper()
	roles := map[string][]clusterRoleRule{}
	for _, block := range codeBlocks(t, setupPage("kubernetes"), "yaml") {
		var role struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Rules []clusterRoleRule `yaml:"rules"`
		}
		if err := yaml.Unmarshal([]byte(block), &role); err != nil {
			t.Fatalf("parse a YAML block on the Kubernetes page: %v", err)
		}
		if role.Kind == "ClusterRole" {
			roles[role.Metadata.Name] = role.Rules
		}
	}
	return roles
}

// Secrets may only be granted in the optional role, and neither role may grant
// more than a unit needs.
func TestKubernetesRolesGrantExactlyWhatTheConnectorNeeds(t *testing.T) {
	grants := map[string]string{}
	roles := clusterRoles(t)
	for _, file := range []string{"ilune-reader", "ilune-secrets-reader"} {
		if _, ok := roles[file]; !ok {
			t.Fatalf("the Kubernetes page shows no ClusterRole %s", file)
		}
		for _, rule := range roles[file] {
			for _, verb := range rule.Verbs {
				for _, resource := range rule.Resources {
					// A rule for named objects grants "verb resource/name".
					targets := []string{resource}
					if len(rule.ResourceNames) > 0 {
						targets = nil
						for _, name := range rule.ResourceNames {
							targets = append(targets, resource+"/"+name)
						}
					}
					for _, target := range targets {
						permission := verb + " " + target
						if other, ok := grants[permission]; ok && other != file {
							t.Errorf("%s is granted by both %s and %s", permission, other, file)
						}
						grants[permission] = file
					}
				}
			}
		}
	}
	section := docsSection(t, setupPage("kubernetes"))
	needed := map[string]bool{}
	for _, unit := range kubernetes.New().Metadata().Units {
		for _, permission := range unit.Permissions {
			needed[permission] = true
			want := "ilune-reader"
			if strings.HasSuffix(permission, " secrets") {
				want = "ilune-secrets-reader"
			}
			if grants[permission] != want {
				t.Errorf("%s should be granted by %s, not %q", permission, want, grants[permission])
			}
			if line := tableRow(section, unit.ID); !strings.Contains(line, "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	for permission, file := range grants {
		if !needed[permission] {
			t.Errorf("%s grants %s, which no unit needs", file, permission)
		}
	}
}

func TestGitLabDocsMatchTheConnector(t *testing.T) {
	section := docsSection(t, setupPage("gitlab"))
	for _, unit := range gitlab.New().Metadata().Units {
		line := tableRow(section, unit.ID)
		for _, permission := range unit.Permissions {
			if !strings.Contains(line, "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
}

func TestGitHubDocsMatchTheConnector(t *testing.T) {
	section := docsSection(t, setupPage("github"))
	units := github.New().Metadata().Units
	for _, unit := range units {
		line := tableRow(section, unit.ID)
		for _, permission := range unit.Permissions {
			if !strings.Contains(line, "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	onlyUnitRows(t, setupPage("github"), units, false)
}

func TestAWSPolicyAllowsExactlyWhatTheConnectorNeeds(t *testing.T) {
	blocks := codeBlocks(t, setupPage("aws"), "json")
	if len(blocks) != 1 {
		t.Fatalf("the AWS page shows %d policies, want 1", len(blocks))
	}
	data := []byte(blocks[0])
	var policy struct {
		Statement []struct {
			Effect string   `json:"Effect"`
			Action []string `json:"Action"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	var allowed []string
	for _, statement := range policy.Statement {
		if statement.Effect == "Allow" {
			allowed = append(allowed, statement.Action...)
		}
	}
	section := docsSection(t, setupPage("aws"))
	var needed []string
	for _, unit := range aws.New().Metadata().Units {
		for _, permission := range unit.Permissions {
			if !slices.Contains(needed, permission) {
				needed = append(needed, permission)
			}
			if !strings.Contains(tableRow(section, unit.ID), "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	if !sameSet(allowed, needed) {
		t.Errorf("the policy allows %v, the connector needs %v", allowed, needed)
	}
}

func TestGCPRoleGrantsExactlyWhatTheConnectorNeeds(t *testing.T) {
	var data []byte
	for _, block := range codeBlocks(t, setupPage("gcp"), "yaml") {
		if strings.Contains(block, "includedPermissions:") {
			data = []byte(block)
		}
	}
	if data == nil {
		t.Fatal("the Google Cloud page shows no custom role")
	}
	var role struct {
		Permissions []string `yaml:"includedPermissions"`
	}
	if err := yaml.Unmarshal(data, &role); err != nil {
		t.Fatalf("parse role: %v", err)
	}
	section := docsSection(t, setupPage("gcp"))
	var needed []string
	for _, unit := range gcp.New().Metadata().Units {
		for _, permission := range unit.Permissions {
			if !slices.Contains(needed, permission) {
				needed = append(needed, permission)
			}
			if !strings.Contains(tableRow(section, unit.ID), "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	if !sameSet(role.Permissions, needed) {
		t.Errorf("the role grants %v, the connector needs %v", role.Permissions, needed)
	}
}

// The policy may give read, but nothing that fetches or changes a value.
func TestConjurPolicyPermitsOnlyRead(t *testing.T) {
	var policy string
	for _, block := range codeBlocks(t, setupPage("conjur"), "yaml") {
		if strings.Contains(block, "!permit") {
			policy = block
		}
	}
	if policy == "" {
		t.Fatal("the Conjur page shows no policy with a permit")
	}
	if !strings.Contains(policy, "privilege: [ read ]") {
		t.Error("the Conjur policy does not permit read")
	}
	for _, privilege := range []string{"execute", "update", "create"} {
		if strings.Contains(policy, "privilege: [ "+privilege) ||
			strings.Contains(policy, ", "+privilege+" ]") {
			t.Errorf("the Conjur policy permits %s", privilege)
		}
	}
	section := docsSection(t, setupPage("conjur"))
	for _, unit := range conjur.New().Metadata().Units {
		for _, permission := range unit.Permissions {
			if !strings.Contains(tableRow(section, unit.ID), "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
}

// Only list rules are allowed.
func TestAkeylessRulesMatchTheConnector(t *testing.T) {
	section := docsSection(t, setupPage("akeyless"))
	units := akeyless.New().Metadata().Units
	for _, unit := range units {
		for _, permission := range unit.Permissions {
			if !strings.HasPrefix(permission, "list ") {
				t.Errorf("%s needs %q, which is not a list rule", unit.ID, permission)
			}
			if !strings.Contains(tableRow(section, unit.ID), "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	onlyUnitRows(t, setupPage("akeyless"), units, false)
}

func TestDelineaDocsMatchTheConnector(t *testing.T) {
	section := docsSection(t, setupPage("delinea"))
	units := delinea.New().Metadata().Units
	for _, unit := range units {
		for _, permission := range unit.Permissions {
			if !strings.Contains(tableRow(section, unit.ID), "`"+permission+"`") {
				t.Errorf("the docs row for %s does not name %s", unit.ID, permission)
			}
		}
	}
	onlyUnitRows(t, setupPage("delinea"), units, false)
}
