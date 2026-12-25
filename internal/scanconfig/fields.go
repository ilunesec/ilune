package scanconfig

import (
	"regexp"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/sdk"
)

// field is one key that the file can have. ilune validate and the JSON Schema
// both use these declarations, so they cannot disagree.
type field struct {
	name     string
	help     string
	required bool
}

var rootFields = []field{
	{name: "server", help: "The control plane that streams are uploaded " +
		"to and that pings report to; needed only by upload, scan --upload, ping and run."},
	{name: "sources", required: true, help: "One entry per system to " +
		"scan. The key selects it (--source) and is its name in Ilune unless name is set."},
}

var serverFields = []field{
	{name: "url", required: true, help: "The control plane's address; https, except to " +
		"this machine."},
	{name: "token", required: true, help: "The environment variable holding an API token, " +
		`written as "${ILUNE_TOKEN}". A token written into the file is refused.`},
	{name: "plain_http", help: "true allows http to url wherever it is, for a control plane " +
		"on a private network such as Compose's; the token then crosses that network " +
		"unencrypted. Default false."},
}

var sourceFields = []field{
	{name: "integration", required: true, help: "The integration that reads the source, by ID."},
	{name: "name", help: "The source's name in Ilune, when it differs from the key."},
	{name: "credential", required: true, help: "How Ilune signs in: a " +
		"type and that type's settings. Secrets are named, never written here."},
	{name: "hosts", required: true, help: "The only hosts the credential " +
		"may be sent to; *.domain allows one name directly under the domain."},
	{name: "settings", help: "The integration's own settings, such as " +
		"the tenant ID or address."},
	{name: "ca_file", help: "A PEM file of certificate authorities to trust as well as the " +
		"system's."},
	{name: "env", help: "The environment of what the source holds."},
}

// envs are the values that env can have. envAliases are short forms, which Ilune
// stores as the full value.
var (
	envs       = []string{"production", "pre-production", "staging", "testing", "development"}
	envAliases = map[string]string{
		"prod": "production", "prd": "production", "pre-prod": "pre-production",
		"preprod": "pre-production", "dev": "development", "local": "development",
	}
)

// AllSources is the --source value that selects every source. No source can use
// it as its key.
const AllSources = "all"

var (
	// keyPattern makes sure that a key works as a file name (<key>.ndjson) and
	// in a comma-separated --source list.
	keyPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	variablePattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	referencePattern = regexp.MustCompile(`\$\{([^}]*)\}`)
	hostPattern      = regexp.MustCompile(`^` + host + `$`)
	domainPattern    = regexp.MustCompile(`^` + domain + `$`)
)

const (
	host  = `[a-z0-9]([a-z0-9.-]*[a-z0-9])?`
	label = `[a-z0-9]([a-z0-9-]*[a-z0-9])?`
	// domain is the part of a host pattern after "*.". It needs at least two
	// labels, so that "*.com" cannot allow a whole top-level domain.
	domain = label + `(\.` + label + `)+`
	// hostEntry matches one item of hosts, for the JSON Schema. validHost
	// applies the same rule.
	hostEntry = `^(\*\.` + domain + `|` + host + `)$`
)

var credentialHelp = map[string]string{
	"type":             "How Ilune signs in; each integration's page lists the types it accepts.",
	"access_id":        "The Akeyless access ID.",
	"api_url":          "The GitHub API address, for GitHub Enterprise Server.",
	"app_id":           "The GitHub App's ID.",
	"certificate_file": "A PEM file holding the certificate and its private key.",
	"client_id":        "The application (client) ID.",
	"credentials_file": "A Google credential file: a service account key, workload identity " +
		"federation or impersonation configuration. Without it, Application Default Credentials.",
	"installation_id":  "The GitHub App installation's ID.",
	"login":            "The Conjur host or user that signs in.",
	"mount":            "The path the auth method is mounted at.",
	"private_key_file": "The GitHub App's PEM private key.",
	"profile":          "An AWS shared configuration profile; the default one when unset.",
	"role":             "The Vault role to log in as.",
	"role_id":          "The AppRole role ID.",
	"scope":            "The OAuth 2.0 scope to request.",
	"secret_env":       "The environment variable holding the secret.",
	"service_id":       "The Conjur JWT authenticator's service ID.",
	"token_env": "The environment variable holding a token the CI system issued, such " +
		"as GitLab's id_tokens.",
	"token_file": "The file holding the token.",
	"token_url":  "The token endpoint's https address, on a host that hosts lists.",
	"username":   "The account that signs in.",
}

// credentialFields returns the keys that a credential type can have, including
// type.
func credentialFields(kind credentialType) []field {
	fields := []field{{name: "type", required: true, help: credentialHelp["type"]}}
	fields = append(fields, kind.settings...)
	if kind.token {
		fields = append(fields,
			field{name: "token_file", help: credentialHelp["token_file"]},
			field{name: "token_env", help: credentialHelp["token_env"]})
	}
	for i := range fields {
		fields[i].help = credentialHelp[fields[i].name]
	}
	return fields
}

// settingFields returns the settings that an integration can have. A setting
// with a default is never required.
func settingFields(meta sdk.Metadata) []field {
	fields := make([]field, 0, len(meta.Config))
	for _, config := range meta.Config {
		fields = append(fields, field{
			name: config.Name, help: config.Help,
			required: config.Required && config.Default == "",
		})
	}
	return fields
}

// CredentialTypes returns the credential types that an integration accepts, in
// alphabetical order.
func CredentialTypes(meta sdk.Metadata) []string {
	var types []string
	for name, kind := range credentialTypes {
		if slices.Contains(meta.SignIn.AuthMethods, kind.authMethod) {
			types = append(types, name)
		}
	}
	slices.Sort(types)
	return types
}

// validHost reports whether an item of hosts is a host name or a pattern such
// as "*.example.com". The part after "*." needs at least two labels.
func validHost(entry string) bool {
	if domain, ok := strings.CutPrefix(entry, "*."); ok {
		return domainPattern.MatchString(domain)
	}
	return hostPattern.MatchString(entry)
}

func fieldNames(fields []field) []string {
	names := make([]string, 0, len(fields))
	for _, f := range fields {
		names = append(names, f.name)
	}
	return names
}
