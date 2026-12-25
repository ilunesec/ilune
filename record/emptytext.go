package record

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// emptyRule says whether the published schema refuses an empty string at one
// place in a line, and holds the rules for what is inside it.
type emptyRule struct {
	refusesEmpty bool
	properties   map[string]*emptyRule
	additional   *emptyRule
	items        *emptyRule
}

// schemaEmpty holds, for each line type, where the published schema refuses an
// empty string. It is read from the schema itself, so a constraint added there
// is enforced by Decode without a change here.
var schemaEmpty = sync.OnceValues(func() (map[Type]*emptyRule, error) {
	var schema struct {
		Defs map[string]any `json:"$defs"`
	}
	if err := json.Unmarshal(jsonSchema, &schema); err != nil {
		return nil, fmt.Errorf("read the JSON Schema: %w", err)
	}
	reader := emptyRuleReader{defs: schema.Defs, done: map[string]*emptyRule{}}
	rules := map[Type]*emptyRule{}
	for name := range schema.Defs {
		rule, err := reader.ref(name)
		if err != nil {
			return nil, fmt.Errorf("read the JSON Schema: %s: %w", name, err)
		}
		rules[Type(name)] = rule
	}
	return rules, nil
})

type emptyRuleReader struct {
	defs map[string]any
	done map[string]*emptyRule
}

// ref reads a definition once. A definition that refers to itself is an error,
// because reading it would never end.
func (r emptyRuleReader) ref(name string) (*emptyRule, error) {
	if rule, ok := r.done[name]; ok {
		if rule == nil {
			return nil, fmt.Errorf("definition %q refers to itself", name)
		}
		return rule, nil
	}
	definition, ok := r.defs[name].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no definition %q", name)
	}
	r.done[name] = nil
	rule, err := r.read(definition)
	if err != nil {
		return nil, err
	}
	r.done[name] = rule
	return rule, nil
}

// read builds the rule for a schema object from its own keywords, $ref and
// anyOf. It skips if, then, else, not, allOf and oneOf. In the published
// schema, those only hold rules that depend on other fields, which Validate
// checks.
func (r emptyRuleReader) read(node map[string]any) (*emptyRule, error) {
	rule, err := r.readOwn(node)
	if err != nil {
		return nil, err
	}
	if target, ok := node["$ref"].(string); ok {
		referenced, err := r.ref(strings.TrimPrefix(target, "#/$defs/"))
		if err != nil {
			return nil, err
		}
		rule = mergeAll(rule, referenced)
	}
	if branches, ok := node["anyOf"].([]any); ok {
		anyRule, err := r.readAnyOf(branches)
		if err != nil {
			return nil, err
		}
		rule = mergeAll(rule, anyRule)
	}
	return rule, nil
}

// readOwn reads a schema object's own keywords, without $ref and anyOf.
func (r emptyRuleReader) readOwn(node map[string]any) (*emptyRule, error) {
	refuses, err := refusesEmpty(node)
	if err != nil {
		return nil, err
	}
	rule := &emptyRule{refusesEmpty: refuses}
	if properties, ok := node["properties"].(map[string]any); ok {
		rule.properties = map[string]*emptyRule{}
		for name, property := range properties {
			if rule.properties[name], err = r.child(property); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if rule.additional, err = r.child(node["additionalProperties"]); err != nil {
		return nil, err
	}
	if rule.items, err = r.child(node["items"]); err != nil {
		return nil, err
	}
	return rule, nil
}

// child reads a keyword's schema object, such as the value of
// "additionalProperties". false refuses every value, "" included. A missing
// keyword, or true, refuses none.
func (r emptyRuleReader) child(value any) (*emptyRule, error) {
	if value == false {
		return &emptyRule{refusesEmpty: true}, nil
	}
	node, ok := value.(map[string]any)
	if !ok {
		return &emptyRule{}, nil
	}
	return r.read(node)
}

// readAnyOf refuses an empty string only if every branch refuses it. It merges
// the other rules of all branches, which works because at most one branch is an
// object.
func (r emptyRuleReader) readAnyOf(branches []any) (*emptyRule, error) {
	rule := &emptyRule{refusesEmpty: true}
	for _, branch := range branches {
		branchRule, err := r.child(branch)
		if err != nil {
			return nil, err
		}
		refuses := rule.refusesEmpty && branchRule.refusesEmpty
		rule = mergeAll(rule, branchRule)
		rule.refusesEmpty = refuses
	}
	return rule, nil
}

// refusesEmpty tells whether a schema object's own constraints refuse "".
func refusesEmpty(node map[string]any) (bool, error) {
	if length, ok := node["minLength"].(float64); ok && length > 0 {
		return true, nil
	}
	if value, ok := node["const"]; ok && value != "" {
		return true, nil
	}
	if values, ok := node["enum"].([]any); ok && !slices.Contains(values, any("")) {
		return true, nil
	}
	return patternRefusesEmpty(node)
}

func patternRefusesEmpty(node map[string]any) (bool, error) {
	pattern, ok := node["pattern"].(string)
	if !ok {
		return false, nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return false, fmt.Errorf("pattern %q: %w", pattern, err)
	}
	return !compiled.MatchString(""), nil
}

// mergeAll joins the rules of two schema objects that both apply to a value.
func mergeAll(first, second *emptyRule) *emptyRule {
	if first == nil || second == nil {
		if first == nil {
			return second
		}
		return first
	}
	return &emptyRule{
		refusesEmpty: first.refusesEmpty || second.refusesEmpty,
		properties:   mergeProperties(first.properties, second.properties),
		additional:   mergeAll(first.additional, second.additional),
		items:        mergeAll(first.items, second.items),
	}
}

func mergeProperties(first, second map[string]*emptyRule) map[string]*emptyRule {
	if first == nil && second == nil {
		return nil
	}
	merged := map[string]*emptyRule{}
	maps.Copy(merged, first)
	for name, property := range second {
		merged[name] = mergeAll(merged[name], property)
	}
	return merged
}

// checkEmpty refuses an empty string where the schema refuses one. Validate
// cannot do this, because Go reads "" in an optional field as a missing field.
func checkEmpty(lineType Type, data []byte) error {
	rules, err := schemaEmpty()
	if err != nil {
		return err
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("decode %s line: %w", lineType, err)
	}
	if path, found := findEmpty(rules[lineType], value); found {
		field := quotable(strings.TrimPrefix(path, "."))
		return fmt.Errorf("invalid %s line: %q is empty", lineType, field)
	}
	return nil
}

// findEmpty returns the path, below value, of the first refused empty string.
// It checks fields in name order, so the same line always gets the same error.
// It builds the path only after it finds one, because most lines have none.
func findEmpty(rule *emptyRule, value any) (string, bool) {
	if rule == nil {
		return "", false
	}
	switch typed := value.(type) {
	case string:
		return "", typed == "" && rule.refusesEmpty
	case []any:
		for i, item := range typed {
			if below, ok := findEmpty(rule.items, item); ok {
				return fmt.Sprintf("[%d]%s", i, below), true
			}
		}
	case map[string]any:
		return findEmptyField(rule, typed)
	}
	return "", false
}

func findEmptyField(rule *emptyRule, object map[string]any) (string, bool) {
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if below, ok := findEmpty(rule.field(name), object[name]); ok {
			return "." + name + below, true
		}
	}
	return "", false
}

func (r *emptyRule) field(name string) *emptyRule {
	if property, ok := r.properties[name]; ok {
		return property
	}
	return r.additional
}
