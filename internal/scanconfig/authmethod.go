package scanconfig

import (
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/sdk"
)

// Signer adds a credential to a request. The guarded client calls it only for a
// request that it has already allowed, on a copy of that request. Sign edits
// the request instead of returning a token, so that it also works for AWS
// SigV4, which signs each request.
type Signer interface {
	Sign(request *http.Request) error
}

// credentialType is one way of signing in, such as azure_cli. Each
// authentication method has one or more.
type credentialType struct {
	authMethod string
	// settings lists the settings that the type takes, except "type" itself. It
	// also leaves out "token_file" and "token_env" when token is true. Both
	// ilune validate and the JSON Schema use this list.
	settings []field
	// token is true if the type reads a token that a platform or CI system
	// issued. The user sets either token_file or token_env.
	token bool
	// parse checks the settings and returns a function that builds the signer.
	parse func(Credential) (buildSigner, error)
}

// buildSigner builds the signer for a source. audiences are the token audiences
// that the connector declares. Sign-in requests go through base.
type buildSigner func(
	p Source, audiences map[string]string, base http.RoundTripper,
) (Signer, error)

// credentialTypes holds every credential type, by name. Each name belongs to
// one authentication method.
var credentialTypes = func() map[string]credentialType {
	all := maps.Clone(azureTypes)
	maps.Copy(all, vaultTypes)
	maps.Copy(all, kubernetesTypes)
	maps.Copy(all, bearerTypes)
	maps.Copy(all, githubTypes)
	maps.Copy(all, awsTypes)
	maps.Copy(all, googleTypes)
	maps.Copy(all, conjurTypes)
	maps.Copy(all, akeylessTypes)
	maps.Copy(all, oauth2Types)
	return all
}()

// Signer builds the signer for the source's credential. It refuses a credential
// that the connector does not accept, before any request is made. Sign-in
// requests go through base, or through http.DefaultTransport if base is nil.
func (p Source) Signer(signIn sdk.SignIn, base http.RoundTripper) (Signer, error) {
	kind, ok := credentialTypes[p.Credential.Type]
	if !ok {
		return nil, fmt.Errorf("source %q: unsupported credential type %q",
			p.Key, p.Credential.Type)
	}
	if !slices.Contains(signIn.AuthMethods, kind.authMethod) {
		return nil, fmt.Errorf("source %q: credential type %q uses the %s "+
			"authentication method, but integration %q accepts only %s", p.Key, p.Credential.Type,
			kind.authMethod, p.Integration, strings.Join(signIn.AuthMethods, ", "))
	}
	if setting := p.Credential.placeholder(); setting != "" {
		return nil, fmt.Errorf("source %q: credential.%s still holds a placeholder; "+
			"replace it with the real value", p.Key, setting)
	}
	build, err := kind.parse(p.Credential)
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", p.Key, err)
	}
	signer, err := build(p, signIn.Audiences, p.transport(base))
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", p.Key, err)
	}
	return signer, nil
}

// decodeSettings decodes a credential's settings into T. It fails if T has no
// field for a setting. This catches a setting that was declared for a type but
// never added to its struct.
func decodeSettings[T any](c Credential) (T, error) {
	var settings T
	allowed := settingNames(reflect.TypeFor[T]())
	for i := 0; i+1 < len(c.node.Content); i += 2 {
		name := c.node.Content[i].Value
		if name != "type" && !slices.Contains(allowed, name) {
			return settings, fmt.Errorf("credential type %q has no setting %q", c.Type, name)
		}
	}
	if c.node.Kind == 0 {
		return settings, nil
	}
	if err := c.node.Decode(&settings); err != nil {
		return settings, fmt.Errorf("credential type %q: %w", c.Type, err)
	}
	return settings, nil
}

// settingNames returns the YAML names of t's fields, including those of inlined
// structs.
func settingNames(t reflect.Type) []string {
	names := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		name, options, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if options == "inline" {
			names = append(names, settingNames(t.Field(i).Type)...)
			continue
		}
		names = append(names, name)
	}
	return names
}
