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
}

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
	var hosts []string
	if meta.Hosts != nil {
		hosts = meta.Hosts(source.Settings)
	}
	if len(hosts) == 0 {
		return Entry{}, fmt.Errorf("%w: integration %q gives no host for the source's settings",
			ErrNoEntry, meta.ID)
	}
	key := entryKey(source.Name)
	document := mapNode(keyNode(key), entryNode(source, meta.ID, key, hosts, credentialType))
	var text strings.Builder
	encoder := yaml.NewEncoder(&text)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return Entry{}, fmt.Errorf("write the entry: %w", err)
	}
	if err := checkEntry(text.String(), meta); err != nil {
		return Entry{}, err
	}
	return Entry{Text: text.String(), CredentialType: credentialType}, nil
}

// entryNode builds the entry, with its keys in the order that the documentation
// uses.
func entryNode(
	source EntrySource, integration, key string, hosts []string, credentialType string,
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
		keyNode("credential"), credentialNode(credentialType, source.Name, source.Settings),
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

// credentialNode builds the credential section. A required setting gets a
// placeholder, or a variable name for secret_env. A shared setting is copied
// from the source. name is the source's name in Ilune.
func credentialNode(credentialType, name string, settings map[string]string) *yaml.Node {
	kind := credentialTypes[credentialType]
	node := mapNode(keyNode("type"), textNode(credentialType))
	for _, setting := range kind.settings {
		value := settings[setting.name]
		switch {
		case setting.required:
			value = placeholder(credentialType, name, setting.name)
		case !slices.Contains(sharedSettings, setting.name) || value == "":
			continue
		}
		node.Content = append(node.Content, keyNode(setting.name), textNode(value))
	}
	if kind.token {
		node.Content = append(node.Content,
			keyNode("token_file"), textNode(placeholder(credentialType, name, "token_file")))
	}
	return node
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
