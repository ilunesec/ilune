package scanconfig

import (
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// parse reads a scanner configuration and collects every problem in it.
func parse(data []byte, opts Options) (File, []Problem) {
	r := &reader{lookup: opts.LookupEnv}
	if r.lookup == nil {
		r.lookup = func(string) (string, bool) { return "", false }
	}
	doc, ok := r.document(data)
	if !ok {
		return File{}, r.sorted()
	}
	var file File
	entries, ok := r.mapping(doc, doc, "", rootFields)
	if !ok {
		return File{}, r.sorted()
	}
	if e, set := entries["server"]; set {
		file.Server = r.server(e)
	}
	if e, set := entries["sources"]; set {
		file.Sources = r.sources(e, opts.Integrations)
	}
	return file, r.sorted()
}

// tokenReference is the only form that server.token can have: one ${VAR} and
// nothing else.
var tokenReference = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

func (r *reader) server(e entry) *Server {
	entries, ok := r.mapping(e.key, e.value, "server", serverFields)
	if !ok {
		return nil
	}
	server := &Server{}
	plainKnown := true
	if p, set := entries["plain_http"]; set {
		server.PlainHTTP, plainKnown = r.boolean(p, "server.plain_http")
	}
	if u, set := entries["url"]; set {
		if value, ok := r.text(u, "server.url", true); ok {
			// If plain_http cannot be read, its own error is enough. Checking
			// the url's scheme would only be a guess.
			if err := CheckServerAddress(value, server.PlainHTTP); err != nil && plainKnown {
				r.fail(resolve(u.value), "server.url %v", err)
			}
			server.URL = value
		}
	}
	if t, set := entries["token"]; set {
		server.TokenVariable = r.tokenVariable(t)
	}
	return server
}

// boolean reads true or false. It refuses anything else, such as True or
// "true", so that a mistake is never read as false. ok is false if the value is
// refused.
func (r *reader) boolean(e entry, path string) (value, ok bool) {
	node := resolve(e.value)
	if node.Kind != yaml.ScalarNode || node.Style != 0 ||
		(node.Value != "true" && node.Value != "false") {
		r.fail(node, "%s must be true or false, unquoted and in lower case", path)
		return false, false
	}
	return node.Value == "true", true
}

// tokenVariable returns the variable named in server.token. The variable does
// not have to be set, because only the commands that send the token read it. A
// token written into the file is refused and never shown.
func (r *reader) tokenVariable(e entry) string {
	node := resolve(e.value)
	match := tokenReference.FindStringSubmatch(node.Value)
	if node.Kind != yaml.ScalarNode || match == nil {
		r.fail(node, `server.token must name the environment variable that holds the token, `+
			`as "${ILUNE_TOKEN}"; a token written into the file is refused (not shown here)`)
		return ""
	}
	return match[1]
}

// CheckServerAddress checks a control plane's address, from server.url or ilune
// upload. The address:
//
//   - must not contain an @
//   - must have a host
//   - must not have a query or fragment
//   - must use https, or http if it is a loopback address or plainHTTP is
//     true
//
// Errors show the address only through fetch.Quoted, because it could hold a
// password.
func CheckServerAddress(value string, plainHTTP bool) error {
	if err := fetch.NoUserInfo("", value); err != nil {
		return err
	}
	address, err := url.Parse(value)
	switch {
	case err != nil || address.Hostname() == "":
		return errors.New("is not a URL such as https://ilune.example.com")
	case address.RawQuery != "" || address.ForceQuery || strings.Contains(value, "#"):
		return errors.New("must not have a query or fragment")
	}
	return schemeError(address, plainHTTP)
}

// schemeError allows https to any host and http to a loopback address. If
// plainHTTP is true, it allows http to any host.
func schemeError(address *url.URL, plainHTTP bool) error {
	switch {
	case plainHTTP && address.Scheme != "http" && address.Scheme != "https":
		return errors.New("must be http or https")
	case !plainHTTP && !allowedScheme(address):
		return errors.New("must be https, except to this machine (localhost, 127.0.0.1 or ::1), " +
			"or with server.plain_http set for a control plane on a private network")
	}
	return nil
}

func allowedScheme(address *url.URL) bool {
	return address.Scheme == "https" || address.Scheme == "http" && loopback(address.Hostname())
}

// loopback reports whether host is localhost or a loopback IP address.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sources reads every source entry. It refuses an empty mapping, and two
// entries with the same name in Ilune.
func (r *reader) sources(e entry, integrations map[string]sdk.Metadata) map[string]Source {
	entries, order, ok := r.pairs(e.value, "sources")
	if !ok {
		return nil
	}
	if len(order) == 0 {
		r.fail(e.key, "sources lists no sources; add at least one")
		return nil
	}
	r.distinctFiles(entries, order)
	sources := make(map[string]Source, len(order))
	names := map[string]entry{}
	for _, key := range order {
		source := r.source(key, entries[key], integrations)
		sources[key] = source
		if first, seen := names[source.Name]; seen {
			r.fail(entries[key].key, "sources.%s and sources.%s (line %d) are both the source "+
				"%q in Ilune; keep one entry per source, or give one a different name", key,
				first.key.Value, first.key.Line, source.Name)
			continue
		}
		names[source.Name] = entries[key]
	}
	return sources
}

// checkKey refuses a key that is reserved, or that does not work as a file name
// or in a --source list.
func (r *reader) checkKey(key string, at *yaml.Node) {
	switch {
	case key == AllSources:
		r.fail(at, "a source cannot be called %q, which --source uses for every source; "+
			"rename it", AllSources)
	case !keyPattern.MatchString(key):
		r.fail(at, "source %q must start with a letter or digit and hold only letters, digits, "+
			"'.', '_' and '-', because it names the file %s.ndjson", key, key)
	}
}

func (r *reader) source(key string, e entry, integrations map[string]sdk.Metadata) Source {
	path := "sources." + key
	r.checkKey(key, e.key)
	source := Source{Key: key, Name: key}
	entries, ok := r.mapping(e.key, e.value, path, sourceFields)
	if !ok {
		return source
	}
	integration, meta, known := r.integrationOf(entries, path, integrations)
	source.Integration = integration
	if n, set := entries["name"]; set {
		if name, ok := r.text(n, path+".name", true); ok {
			source.Name = name
		}
	}
	if h, set := entries["hosts"]; set {
		source.Hosts = r.hosts(h, path+".hosts")
	}
	source.Settings = r.settings(e.key, entries, path, meta, known)
	if c, set := entries["credential"]; set {
		source.Credential = r.credential(c, path+".credential", meta, known)
		r.tokenURLListed(c.key, path, source)
	}
	if c, set := entries["ca_file"]; set {
		source.CAFile, source.roots = r.caFile(c, path+".ca_file")
	}
	source.Env = r.env(e.key, entries, path)
	return source
}

// tokenURLListed refuses an OAuth 2.0 token_url if hosts does not list its
// host. The token request carries the secret, so a reviewer must be able to see
// in hosts where it goes. A scan would refuse the request anyway.
func (r *reader) tokenURLListed(at *yaml.Node, path string, source Source) {
	host := tokenURLHost(source.Credential)
	if host == "" || len(source.Hosts) == 0 || source.AllowsHost(host) {
		return
	}
	r.fail(at, "%s.credential.token_url is on host %q, which %s.hosts does not list; "+
		"add it to hosts, since the token request carries the secret", path, host, path)
}

func (r *reader) hosts(e entry, path string) []string {
	items, ok := r.list(e, path)
	if ok && len(resolve(e.value).Content) == 0 {
		r.fail(resolve(e.value), "%s must list at least one host", path)
	}
	hosts := make([]string, 0, len(items))
	for _, host := range items {
		if !validHost(host.value) {
			r.fail(host.node, "host %q in %s must be a lower-case host name such as "+
				"graph.microsoft.com, or *. and a domain of two or more labels", host.value, path)
		}
		hosts = append(hosts, host.value)
	}
	return hosts
}

// settings reads the integration's settings. If Ilune has the integration, it
// also refuses unknown settings and reports missing ones.
func (r *reader) settings(
	at *yaml.Node, entries map[string]entry, path string, meta sdk.Metadata, known bool,
) map[string]string {
	path += ".settings"
	fields := settingFields(meta)
	e, set := entries["settings"]
	if !set {
		if known {
			r.checkFields(at, path, nil, nil, fields)
		}
		return nil
	}
	values, order, ok := r.pairs(e.value, path)
	if !ok {
		return nil
	}
	if known {
		r.checkFields(e.key, path, values, order, fields)
	}
	settings := make(map[string]string, len(order))
	for _, name := range order {
		if value, ok := r.text(values[name], path+"."+name, true); ok {
			settings[name] = value
		}
	}
	r.tenantID(values, settings, path, meta)
	r.subscriptions(values, settings, path, meta)
	return settings
}

// credential reads a credential and checks it against its type. Apart from the
// type, messages never show the value of a setting that the checks here refuse.
// The type's own checks can show one, such as an app_id that is not a number.
func (r *reader) credential(e entry, path string, meta sdk.Metadata, known bool) Credential {
	entries, order, ok := r.pairs(e.value, path)
	if !ok {
		return Credential{}
	}
	before := r.errorCount()
	name, kind, found := r.credentialType(e.key, entries, path, meta, known)
	if !found {
		return Credential{Type: name}
	}
	r.checkFields(e.key, path, entries, order, credentialFields(kind))
	placeholders := r.credentialValues(entries, order, path)
	r.tokenChoice(e.key, entries, path, kind)
	credential := Credential{Type: name, node: *resolve(e.value)}
	if r.errorCount() == before {
		_, err := kind.parse(credential)
		switch {
		case err != nil && placeholders:
			// A placeholder can make the type's checks fail, for example where
			// a number belongs.
			r.warn(e.key, "%s: %v; check again once its placeholders are replaced", path, err)
		case err != nil:
			r.fail(e.key, "%s: %v", path, err)
		}
	}
	return credential
}

// credentialType reads a credential's type and checks that its integration
// accepts it.
func (r *reader) credentialType(
	at *yaml.Node, entries map[string]entry, path string, meta sdk.Metadata, known bool,
) (string, credentialType, bool) {
	t, set := entries["type"]
	if !set {
		r.fail(at, "%s needs type: %s", path, firstSentence(credentialHelp["type"]))
		return "", credentialType{}, false
	}
	name, ok := r.text(t, path+".type", false)
	if !ok {
		return "", credentialType{}, false
	}
	allowed := sortedKeys(credentialTypes)
	if known {
		allowed = CredentialTypes(meta)
	}
	kind, exists := credentialTypes[name]
	switch {
	case !exists:
		r.fail(resolve(t.value), "%s.type %q is not a credential type%s", path, name,
			suggestion(name, allowed))
	case !slices.Contains(allowed, name):
		r.fail(resolve(t.value), "%s.type %q cannot sign in to integration %q; it accepts: %s",
			path, name, meta.ID, strings.Join(allowed, ", "))
	default:
		return name, kind, true
	}
	return name, credentialType{}, false
}

// credentialValues checks every credential setting except type. It reports
// whether any of them holds a placeholder.
func (r *reader) credentialValues(entries map[string]entry, order []string, path string) bool {
	placeholders := false
	for _, setting := range order {
		if setting != "type" && r.credentialValue(entries[setting], path+"."+setting) {
			placeholders = true
		}
	}
	return placeholders
}

// credentialValue checks one credential setting. secret_env and token_env must
// name a variable. If one does not, the message does not show the value,
// because it may be the secret itself. placeholder is true for a value such as
// "<client id>", which gives a warning.
func (r *reader) credentialValue(e entry, path string) (placeholder bool) {
	value, ok := r.text(e, path, false)
	if !ok {
		return false
	}
	isVariable := strings.HasSuffix(path, ".secret_env") || strings.HasSuffix(path, ".token_env")
	if isVariable && !variablePattern.MatchString(value) {
		r.fail(resolve(e.value), "%s must name an environment variable, such as VAULT_TOKEN; "+
			"the value is not shown, in case it is the secret itself", path)
		return false
	}
	if isPlaceholder(value) {
		r.warn(resolve(e.value), "%s still holds a placeholder; replace it before scanning", path)
		return true
	}
	return false
}

// tokenChoice makes sure that a type that reads an issued token has either
// token_file or token_env, but not both.
func (r *reader) tokenChoice(
	at *yaml.Node, entries map[string]entry, path string, kind credentialType,
) {
	if !kind.token {
		return
	}
	_, file := entries["token_file"]
	_, env := entries["token_env"]
	switch {
	case file && env:
		r.fail(at, "%s sets both token_file and token_env; keep one", path)
	case !file && !env:
		r.fail(at, "%s needs token_file or token_env: the file or environment variable "+
			"holding the token the CI system issued", path)
	}
}

func (r *reader) caFile(e entry, path string) (string, *x509.CertPool) {
	file, ok := r.text(e, path, true)
	if !ok {
		return "", nil
	}
	roots, err := loadRoots(file)
	if err != nil {
		r.fail(resolve(e.value), "%s: %v", path, err)
		return file, nil
	}
	return file, roots
}

// env reads a source's environment. A short form, such as prod, becomes the
// full name.
func (r *reader) env(at *yaml.Node, entries map[string]entry, path string) string {
	e, set := entries["env"]
	if !set {
		r.warn(at, "%s has no env; set it to one of %s", path, strings.Join(envs, ", "))
		return ""
	}
	value, ok := r.text(e, path+".env", true)
	if !ok {
		return ""
	}
	if full, isAlias := envAliases[value]; isAlias {
		return full
	}
	if slices.Contains(envs, value) {
		return value
	}
	r.fail(resolve(e.value), "%s.env %q is not an environment%s", path, value,
		suggestion(value, append(slices.Clone(envs), sortedKeys(envAliases)...)))
	return ""
}

// distinctFiles refuses keys that differ only in upper and lower case. Each key
// names a file, <key>.ndjson. On macOS and Windows, those would be the same
// file.
func (r *reader) distinctFiles(entries map[string]entry, order []string) {
	seen := map[string]string{}
	for _, key := range order {
		folded := strings.ToLower(key)
		if first, clash := seen[folded]; clash {
			r.fail(entries[key].key, "sources.%s and sources.%s differ only in case, so their "+
				"files %s.ndjson and %s.ndjson would be one file on macOS and Windows; "+
				"rename one", key, first, key, first)
			continue
		}
		seen[folded] = key
	}
}
