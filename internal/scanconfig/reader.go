package scanconfig

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/internal/experimental"
	"github.com/ilunesec/ilune/sdk"
)

// reader reads the parsed file. It collects every problem with its position,
// instead of stopping at the first.
type reader struct {
	lookup   func(string) (string, bool)
	problems []Problem
}

// entry is one key of a mapping and its value.
type entry struct{ key, value *yaml.Node }

// item is one value of a list, with the node that gives its position.
type item struct {
	value string
	node  *yaml.Node
}

func (r *reader) report(severity Severity, node *yaml.Node, format string, args ...any) {
	problem := Problem{Severity: severity, Message: fmt.Sprintf(format, args...)}
	if node != nil {
		problem.Line, problem.Column = node.Line, node.Column
	}
	r.problems = append(r.problems, problem)
}

func (r *reader) fail(node *yaml.Node, format string, args ...any) {
	r.report(SeverityError, node, format, args...)
}

func (r *reader) warn(node *yaml.Node, format string, args ...any) {
	r.report(SeverityWarning, node, format, args...)
}

func (r *reader) errorCount() int {
	count := 0
	for _, problem := range r.problems {
		if problem.Severity == SeverityError {
			count++
		}
	}
	return count
}

// sorted returns the problems in the order they appear in the file.
func (r *reader) sorted() []Problem {
	slices.SortStableFunc(r.problems, func(a, b Problem) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
	})
	return r.problems
}

var syntaxPattern = regexp.MustCompile(`^yaml: line (\d+): (.*)$`)

// document parses data as exactly one YAML document and returns its content.
func (r *reader) document(data []byte) (*yaml.Node, bool) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	err := decoder.Decode(&doc)
	if errors.Is(err, io.EOF) || err == nil && len(doc.Content) == 0 {
		r.problems = append(r.problems, Problem{
			Line: 1, Column: 1, Severity: SeverityError,
			Message: "the file is empty; it needs a sources mapping",
		})
		return nil, false
	}
	if err != nil {
		r.syntax(err)
		return nil, false
	}
	if !r.onlyEmptyDocuments(decoder) {
		return nil, false
	}
	return doc.Content[0], true
}

// syntax reports a YAML syntax error. The YAML library gives the line but not
// the column.
func (r *reader) syntax(err error) {
	problem := Problem{Severity: SeverityError, Message: "YAML syntax: " +
		strings.TrimPrefix(err.Error(), "yaml: ")}
	if match := syntaxPattern.FindStringSubmatch(err.Error()); match != nil {
		problem.Line, _ = strconv.Atoi(match[1])
		problem.Message = "YAML syntax: " + match[2]
	}
	r.problems = append(r.problems, problem)
}

// resolve follows a YAML alias (*name) to the value that it stands for.
func resolve(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

// describe names a mapping in messages. An empty path means the whole file.
func describe(path string) string {
	if path == "" {
		return "the file"
	}
	return path
}

// join adds key to a path, as in sources.prod.hosts.
func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// pairs returns a mapping's entries by key, and the keys in file order. It
// reports a key that is set twice. ok is false if node is not a mapping.
func (r *reader) pairs(node *yaml.Node, path string) (map[string]entry, []string, bool) {
	node = resolve(node)
	if node.Kind != yaml.MappingNode {
		r.fail(node, "%s must be a mapping of keys to values", describe(path))
		return nil, nil, false
	}
	entries := map[string]entry{}
	var order []string
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := resolve(node.Content[i])
		if key.Kind != yaml.ScalarNode {
			r.fail(key, "a key in %s must be a single word", describe(path))
			continue
		}
		if first, seen := entries[key.Value]; seen {
			r.fail(key, "%s is set twice; the first is on line %d", join(path, key.Value),
				first.key.Line)
			continue
		}
		entries[key.Value] = entry{key: key, value: node.Content[i+1]}
		order = append(order, key.Value)
	}
	return entries, order, true
}

// checkFields reports keys that are not in fields, and required keys that are
// missing. A missing key has no position of its own, so it is reported at the
// node at.
func (r *reader) checkFields(
	at *yaml.Node, path string, entries map[string]entry, order []string, fields []field,
) {
	names := fieldNames(fields)
	for _, name := range order {
		if !slices.Contains(names, name) {
			r.fail(entries[name].key, "%s has no key %q%s", describe(path), name,
				suggestion(name, names))
		}
	}
	for _, f := range fields {
		if _, set := entries[f.name]; f.required && !set {
			r.fail(at, "%s needs %s: %s", describe(path), f.name, firstSentence(f.help))
		}
	}
}

// mapping reads a mapping and checks its keys against fields.
func (r *reader) mapping(
	at, node *yaml.Node, path string, fields []field,
) (map[string]entry, bool) {
	entries, order, ok := r.pairs(node, path)
	if ok {
		r.checkFields(at, path, entries, order, fields)
	}
	return entries, ok
}

// text reads a single value. If vars is true, it replaces ${VAR} references.
// Credentials are read with vars set to false: references are then refused, and
// messages never show the value.
func (r *reader) text(e entry, path string, vars bool) (string, bool) {
	node := resolve(e.value)
	switch {
	case node.Kind != yaml.ScalarNode:
		r.fail(node, "%s must be a single value, not a list or mapping", path)
		return "", false
	case node.ShortTag() == "!!null" || node.Value == "":
		r.fail(e.key, "%s has no value", path)
		return "", false
	}
	r.retyped(node, path, vars)
	if vars {
		return r.expand(node, path)
	}
	if strings.Contains(node.Value, "${") {
		r.fail(node, "%s cannot use ${...}: a credential names where its secret comes from, "+
			"with secret_env, token_env or token_file", path)
		return "", false
	}
	return node.Value, true
}

// ambiguous are the unquoted values that some YAML readers take as true or
// false.
var ambiguous = []string{"y", "n", "yes", "no", "on", "off", "true", "false"}

// retyped warns about an unquoted value that YAML may read as a number, a
// boolean or a date. The message shows the value only if quote is true.
func (r *reader) retyped(node *yaml.Node, path string, quote bool) {
	if node.Style != 0 {
		return
	}
	tag := node.ShortTag()
	if tag == "!!str" && !slices.Contains(ambiguous, strings.ToLower(node.Value)) {
		return
	}
	if !quote {
		r.warn(node, "%s is not quoted, and YAML may read it as something other than text; "+
			"quote it", path)
		return
	}
	r.warn(node, "%s is not quoted, and YAML may read %s as something other than text; "+
		"write it as %q", path, node.Value, node.Value)
}

// expand replaces each ${VAR} with the variable's value. A variable that is not
// set is an error, never an empty value.
func (r *reader) expand(node *yaml.Node, path string) (string, bool) {
	matches := referencePattern.FindAllStringSubmatch(node.Value, -1)
	if strings.Count(node.Value, "${") != len(matches) {
		r.fail(node, "%s has a ${ without a closing }", path)
		return "", false
	}
	ok := true
	for _, match := range matches {
		if !variablePattern.MatchString(match[1]) {
			r.fail(node, "%s: ${%s} is not an environment variable name", path, match[1])
			ok = false
		} else if _, set := r.lookup(match[1]); !set {
			r.fail(node, "%s uses ${%s}, but the environment variable %s is not set", path,
				match[1], match[1])
			ok = false
		}
	}
	if !ok {
		return "", false
	}
	value := referencePattern.ReplaceAllStringFunc(node.Value, func(reference string) string {
		value, _ := r.lookup(reference[2 : len(reference)-1])
		return value
	})
	if value == "" {
		r.fail(node, "%s is empty once its environment variables are replaced", path)
		return "", false
	}
	return value, true
}

// list reads a list of values, replacing ${VAR} references.
func (r *reader) list(e entry, path string) ([]item, bool) {
	node := resolve(e.value)
	if node.Kind != yaml.SequenceNode {
		r.fail(node, `%s must be a list, such as ["graph.microsoft.com"]`, path)
		return nil, false
	}
	items := make([]item, 0, len(node.Content))
	for i, child := range node.Content {
		value, ok := r.text(entry{key: e.key, value: child}, fmt.Sprintf("%s[%d]", path, i), true)
		if ok {
			items = append(items, item{value: value, node: resolve(child)})
		}
	}
	return items, true
}

// firstSentence returns the first sentence of a help text, for use after a
// colon. It starts in lower case and has no full stop.
func firstSentence(text string) string {
	sentence, _, _ := strings.Cut(text, ". ")
	return lowerFirst(strings.TrimSuffix(sentence, "."))
}

func lowerFirst(text string) string {
	if text == "" {
		return text
	}
	return strings.ToLower(text[:1]) + text[1:]
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

// integrationOf reads a source's integration. The last result is false if Ilune
// does not have that integration.
func (r *reader) integrationOf(
	entries map[string]entry, path string, integrations map[string]sdk.Metadata,
) (string, sdk.Metadata, bool) {
	e, set := entries["integration"]
	if !set {
		return "", sdk.Metadata{}, false
	}
	id, ok := r.text(e, path+".integration", true)
	if !ok {
		return "", sdk.Metadata{}, false
	}
	meta, known := integrations[id]
	switch missing := experimental.Missing(id); {
	case known:
	case missing != "":
		r.fail(resolve(e.value), "%s: %s", path, missing)
	default:
		r.fail(resolve(e.value), "%s.integration %q is not an integration%s", path, id,
			suggestion(id, sortedKeys(integrations)))
	}
	return id, meta, known
}

// onlyEmptyDocuments reports whether the rest of the file is empty. A "---" at
// the end is allowed, but a second document is not.
func (r *reader) onlyEmptyDocuments(decoder *yaml.Decoder) bool {
	for {
		var extra yaml.Node
		err := decoder.Decode(&extra)
		switch {
		case errors.Is(err, io.EOF):
			return true
		case err != nil:
			r.syntax(err)
			return false
		case !emptyDocument(&extra):
			r.fail(&extra, "the file holds more than one YAML document; keep one")
			return false
		}
	}
}

// emptyDocument reports whether a document has nothing in it. YAML reads such a
// document as one empty null value.
func emptyDocument(doc *yaml.Node) bool {
	if len(doc.Content) == 0 {
		return true
	}
	value := doc.Content[0]
	return len(doc.Content) == 1 && value.ShortTag() == "!!null" && value.Value == ""
}
