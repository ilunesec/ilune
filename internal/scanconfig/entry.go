package scanconfig

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/sdk"
)

// EntrySource holds what RenderEntry needs to know about a source.
type EntrySource struct {
	// Name is the source's name in Ilune. Scanners find the source by this name.
	Name string
	// Settings are the integration's settings, as Ilune stores them for the
	// source.
	Settings map[string]string
	// Env is the source's environment. If it is empty, the entry has no env.
	Env string
	// CredentialType is the credential type to sign in with. If it is empty,
	// the entry uses the one that the integration recommends.
	CredentialType string
	// ClientID, CertificateFile and TokenEnv are credential settings that the
	// caller knows. Each replaces a placeholder. A value that the credential
	// type does not take is refused.
	ClientID        string
	CertificateFile string
	TokenEnv        string
}

// ErrValue means that the entry cannot take a value that the caller gave.
var ErrValue = errors.New("unusable credential value")

// ErrCredentialType means that the integration does not accept the credential
// type. It is also returned when no type is given and the integration
// recommends none.
var ErrCredentialType = errors.New("unusable credential type")

// ErrNoEntry means that Ilune cannot generate an entry for the source, for
// example because its settings give no host.
var ErrNoEntry = errors.New("the entry cannot be generated")

// Entry is a generated source entry.
type Entry struct {
	// Text is the entry as YAML, starting with its key. It goes under sources
	// in the file.
	Text string
	// CredentialType is the type that the entry uses: the requested one, or the
	// one that the integration recommends.
	CredentialType string
	// SecretEnv is the variable that the entry reads the secret from, or "" if
	// the type reads none.
	SecretEnv string
}

// RenderEntry writes a source's entry for ilune.yaml. If Ilune cannot know a
// credential setting, the entry has a placeholder such as "<client id>". ilune
// validate warns about a placeholder, and a scan refuses it. The entry never
// contains a secret, only the name of the source's own environment variable for
// it. RenderEntry parses the entry before returning it, so that the entry never
// has an error.
func RenderEntry(source EntrySource, meta sdk.Metadata) (Entry, error) {
	credentialType := source.CredentialType
	if credentialType == "" {
		credentialType = meta.SignIn.CredentialType
	}
	types := CredentialTypes(meta)
	if !slices.Contains(types, credentialType) {
		return Entry{}, fmt.Errorf("%w: integration %q takes %s", ErrCredentialType, meta.ID,
			strings.Join(types, ", "))
	}
	if err := checkGiven(source, credentialType); err != nil {
		return Entry{}, err
	}
	var hosts []string
	if meta.Hosts != nil {
		hosts = meta.Hosts(source.Settings)
	}
	if len(hosts) == 0 {
		return Entry{}, fmt.Errorf("%w: integration %q gives no host for the source's settings",
			ErrNoEntry, meta.ID)
	}
	key := entryKey(source.Name)
	credential, secretEnv := credentialNode(credentialType, source)
	document := mapNode(keyNode(key), entryNode(source, meta.ID, key, hosts, credential))
	var text strings.Builder
	encoder := yaml.NewEncoder(&text)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return Entry{}, fmt.Errorf("write the entry: %w", err)
	}
	if err := checkEntry(text.String(), meta); err != nil {
		return Entry{}, err
	}
	return Entry{
		Text: text.String(), CredentialType: credentialType, SecretEnv: secretEnv,
	}, nil
}

// Characters that a given value may have. Quoting is not enough, because ilune
// expands ${VAR} when it reads the file, and reads <...> as a placeholder.
var (
	certificatePath = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,255}$`)
	variableName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// checkGiven refuses a given value that the credential type does not take, or
// that is not safe to write. The error does not repeat the value, because
// someone may have put a secret there by mistake.
func checkGiven(source EntrySource, credentialType string) error {
	kind := credentialTypes[credentialType]
	takes := func(name string) bool {
		return slices.ContainsFunc(kind.settings, func(f field) bool { return f.name == name })
	}
	// Other sign-in methods have a client_id too, but not always a GUID.
	_, azure := azureTypes[credentialType]
	for _, given := range []struct {
		name, value string
		taken       bool
		form        *regexp.Regexp
	}{
		{"client_id", source.ClientID, azure && takes("client_id"), azureGUID},
		{"certificate_file", source.CertificateFile, takes("certificate_file"), certificatePath},
		{"token_env", source.TokenEnv, kind.token, variableName},
	} {
		switch {
		case given.value == "":
		case !given.taken:
			return fmt.Errorf("%w: credential type %q takes no %s", ErrValue, credentialType,
				given.name)
		case !given.form.MatchString(given.value):
			return fmt.Errorf("%w: %s must match %s", ErrValue, given.name, given.form)
		}
	}
	return nil
}

// entryNode builds the entry, with its keys in the order that the documentation
// uses.
func entryNode(
	source EntrySource, integration, key string, hosts []string, credential *yaml.Node,
) *yaml.Node {
	node := mapNode(keyNode("integration"), textNode(integration))
	if key != source.Name {
		node.Content = append(node.Content, keyNode("name"), textNode(source.Name))
	}
	hostList := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
	for _, host := range hosts {
		hostList.Content = append(hostList.Content, textNode(host))
	}
	node.Content = append(node.Content,
		keyNode("credential"), credential,
		keyNode("hosts"), hostList)
	if len(source.Settings) > 0 {
		settings := mapNode()
		for _, name := range sortedKeys(source.Settings) {
			settings.Content = append(settings.Content, keyNode(name), textNode(source.Settings[name]))
		}
		node.Content = append(node.Content, keyNode("settings"), settings)
	}
	if source.Env != "" {
		node.Content = append(node.Content, keyNode("env"), textNode(source.Env))
	}
	return node
}

// sharedSettings are settings that must be the same for signing in and for the
// integration, such as the api_url of GitHub Enterprise.
var sharedSettings = []string{"api_url"}

// credentialNode builds the credential section, and returns the variable that
// it reads the secret from. A value that the caller gave is written as it is.
// Otherwise a required setting gets a placeholder, or a variable name for
// secret_env. A shared setting is copied from the source.
func credentialNode(credentialType string, source EntrySource) (*yaml.Node, string) {
	kind := credentialTypes[credentialType]
	node := mapNode(keyNode("type"), textNode(credentialType))
	given := map[string]string{
		"client_id": source.ClientID, "certificate_file": source.CertificateFile,
	}
	secretEnv := ""
	for _, setting := range kind.settings {
		value := given[setting.name]
		switch {
		case value != "":
		case setting.required:
			value = placeholder(credentialType, source.Name, setting.name)
		case slices.Contains(sharedSettings, setting.name):
			value = source.Settings[setting.name]
		}
		if value == "" {
			continue
		}
		if setting.name == "secret_env" {
			secretEnv = value
		}
		node.Content = append(node.Content, keyNode(setting.name), textNode(value))
	}
	if kind.token {
		node.Content = append(node.Content, tokenNodes(credentialType, source)...)
	}
	return node, secretEnv
}

// tokenNodes returns the setting that says where a platform's token is: the
// caller's variable, or a placeholder for a file.
func tokenNodes(credentialType string, source EntrySource) []*yaml.Node {
	if source.TokenEnv != "" {
		return []*yaml.Node{keyNode("token_env"), textNode(source.TokenEnv)}
	}
	file := placeholder(credentialType, source.Name, "token_file")
	return []*yaml.Node{keyNode("token_file"), textNode(file)}
}

// notVariable matches characters that an environment variable's name cannot
// have.
var notVariable = regexp.MustCompile(`[^A-Z0-9_]+`)

// placeholder returns what to write for a setting that Ilune cannot know. For
// secret_env, that is a real variable name. Each source gets its own, so that
// two sources never read the same secret.
func placeholder(credentialType, name, setting string) string {
	_, azure := azureTypes[credentialType]
	switch {
	case setting == "client_id" && azure:
		return "<application (client) ID>"
	case setting == "token_file" && credentialType == TypeWorkloadIdentity:
		return "<file holding the federated token>"
	case setting == "secret_env":
		return secretVariable(name)
	}
	return "<" + strings.ReplaceAll(setting, "_", " ") + ">"
}

// secretVariable returns the name of the variable that holds a source's secret.
// The name includes a short hash, because sources such as prod-eu and prod.eu
// would otherwise share a variable.
func secretVariable(name string) string {
	sum := sha256.Sum256([]byte(name))
	key := notVariable.ReplaceAllString(strings.ToUpper(entryKey(name)), "_")
	return fmt.Sprintf("ILUNE_%s_%X_SECRET", key, sum[:3])
}

// isPlaceholder reports whether a value is a placeholder, such as "<client
// id>".
func isPlaceholder(value string) bool {
	return len(value) > 2 && strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">")
}

// placeholder returns the name of the first setting that still holds a
// placeholder, or "" if there is none.
func (c Credential) placeholder() string {
	for i := 0; i+1 < len(c.node.Content); i += 2 {
		if isPlaceholder(resolve(c.node.Content[i+1]).Value) {
			return c.node.Content[i].Value
		}
	}
	return ""
}

// notKeyRun matches characters that a key cannot have.
var notKeyRun = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// entryKey turns a source's name into a valid key. A name that is already valid
// stays the same.
func entryKey(name string) string {
	if keyPattern.MatchString(name) && name != AllSources {
		return name
	}
	key := strings.Trim(notKeyRun.ReplaceAllString(name, "-"), "-._")
	if key == "" || key == AllSources {
		return "source"
	}
	return key
}

// checkEntry parses the entry as the only source in a file, and refuses it if
// there is any error.
func checkEntry(entry string, meta sdk.Metadata) error {
	var file strings.Builder
	file.WriteString("sources:\n")
	for line := range strings.Lines(entry) {
		file.WriteString("  " + line)
	}
	opts := Options{Integrations: map[string]sdk.Metadata{meta.ID: meta}}
	_, problems := parse([]byte(file.String()), opts)
	var errs []string
	for _, problem := range problems {
		if problem.Severity == SeverityError {
			errs = append(errs, problem.Message)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: it does not parse back: %s", ErrNoEntry, strings.Join(errs, "; "))
	}
	return nil
}

func mapNode(content ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Content: content}
}

func keyNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func textNode(value string) *yaml.Node {
	node := keyNode(value)
	node.Style = yaml.DoubleQuotedStyle
	return node
}
