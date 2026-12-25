package scanconfig

import (
	"encoding/json"
	"slices"

	"github.com/ilunesec/ilune/sdk"
)

type object = map[string]any

// varText accepts a value with a ${VAR} reference. Only ilune validate can check
// such a value, because it reads the environment.
var varText = object{"type": "string", "pattern": `\$\{`}

// Schema returns the file's JSON Schema, which lets an editor check the file as
// the user types. It uses the same declarations as ilune validate. ilune validate
// also checks the environment, files, duplicate names and the form of each
// value.
func Schema(integrations map[string]sdk.Metadata) ([]byte, error) {
	defs := object{"source": sourceSchema(integrations)}
	for _, id := range sortedKeys(integrations) {
		meta := integrations[id]
		settings := mappingSchema(settingFields(meta), text)
		if slices.Contains(tenantKeyed, id) {
			requireTenantID(settings)
		}
		defs["settings-"+id] = settings
		defs["credential-"+id] = credentialSchema(meta)
	}
	for _, meta := range integrations {
		for _, name := range CredentialTypes(meta) {
			defs["credential-type-"+name] = credentialTypeSchema(credentialTypes[name])
		}
	}
	server := mappingSchema(serverFields, text)
	properties, _ := server["properties"].(object)
	properties["token"] = withHelp(object{"type": "string", "pattern": tokenReference.String()},
		fieldNamed(serverFields, "token"))
	properties["plain_http"] = withHelp(object{"type": "boolean"},
		fieldNamed(serverFields, "plain_http"))
	schema := object{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"title":       "Ilune scanner configuration (ilune.yaml)",
		"description": "The sources a scanner scans and the control plane it reports to.",
		"type":        "object", "additionalProperties": false,
		"required": requiredNames(rootFields),
		"properties": object{
			"server": withHelp(server, fieldNamed(rootFields, "server")),
			"sources": withHelp(object{
				"type": "object", "minProperties": 1,
				"propertyNames": object{
					"pattern": keyPattern.String(), "not": object{"const": AllSources},
				},
				"additionalProperties": object{"$ref": "#/$defs/source"},
			}, fieldNamed(rootFields, "sources")),
		},
		"$defs": defs,
	}
	return json.MarshalIndent(schema, "", "  ")
}

// scalar is a single value. It allows an unquoted number or boolean, because
// ilune validate only warns about those.
var scalar = []string{"string", "number", "boolean"}

// text accepts any single value outside a credential, including a ${VAR}
// reference.
func text(field) object {
	return object{"type": scalar, "minLength": 1}
}

// oneOf accepts one of values, or a ${VAR} reference.
func oneOf(values []string) object {
	return object{"type": "string", "anyOf": []any{object{"enum": values}, varText}}
}

// requireTenantID makes tenant_id accept only a tenant ID, a ${VAR} reference
// or a placeholder such as "<tenant ID>". ilune validate checks the reference's
// value and warns about the placeholder.
func requireTenantID(settings object) {
	properties, _ := settings["properties"].(object)
	tenant, ok := properties[settingTenantID].(object)
	if !ok {
		return
	}
	delete(tenant, "minLength")
	tenant["type"] = "string"
	tenant["anyOf"] = []any{
		object{"pattern": azureGUID.String()}, varText, object{"pattern": `^<[\s\S]+>$`},
	}
}

func withHelp(schema object, f field) object {
	if f.help != "" {
		schema["description"] = f.help
	}
	return schema
}

func requiredNames(fields []field) []string {
	names := []string{}
	for _, f := range fields {
		if f.required {
			names = append(names, f.name)
		}
	}
	return names
}

// mappingSchema describes a mapping that can have only the given fields. value
// returns the schema of a field's value.
func mappingSchema(fields []field, value func(field) object) object {
	properties := object{}
	for _, f := range fields {
		properties[f.name] = withHelp(value(f), f)
	}
	return object{
		"type": "object", "additionalProperties": false,
		"required": requiredNames(fields), "properties": properties,
	}
}

// sourceSchema describes a source entry. Its credential types and settings
// depend on the integration.
func sourceSchema(integrations map[string]sdk.Metadata) object {
	source := mappingSchema(sourceFields, text)
	properties, _ := source["properties"].(object)
	allEnvs := append(slices.Clone(envs), sortedKeys(envAliases)...)
	for name, schema := range map[string]object{
		"integration": oneOf(sortedKeys(integrations)),
		"env":         oneOf(allEnvs),
		"credential":  {"type": "object", "required": []string{"type"}},
		"settings":    {"type": "object", "additionalProperties": text(field{})},
		// ilune validate only warns about an unquoted host name that is all
		// digits.
		"hosts": {"type": "array", "minItems": 1, "items": object{"anyOf": []any{
			object{"type": "string", "pattern": hostEntry},
			varText,
			object{"type": "integer", "minimum": 0},
		}}},
	} {
		properties[name] = withHelp(schema, fieldNamed(sourceFields, name))
	}
	var each []any
	for _, id := range sortedKeys(integrations) {
		then := object{"properties": object{
			"credential": object{"$ref": "#/$defs/credential-" + id},
			"settings":   object{"$ref": "#/$defs/settings-" + id},
		}}
		if len(requiredNames(settingFields(integrations[id]))) > 0 {
			then["required"] = []string{"settings"}
		}
		each = append(each, ifThen("integration", id, then))
	}
	source["allOf"] = each
	return source
}

func ifThen(key, value string, then object) object {
	return object{
		"if": object{
			"properties": object{key: object{"const": value}}, "required": []string{key},
		},
		"then": then,
	}
}

func fieldNamed(fields []field, name string) field {
	index := slices.IndexFunc(fields, func(f field) bool { return f.name == name })
	if index < 0 {
		return field{name: name}
	}
	return fields[index]
}

// credentialSchema allows only the credential types that the integration
// accepts.
func credentialSchema(meta sdk.Metadata) object {
	types := CredentialTypes(meta)
	each := make([]any, 0, len(types))
	for _, name := range types {
		each = append(each, ifThen("type", name, object{"$ref": "#/$defs/credential-type-" + name}))
	}
	return object{
		"type": "object", "required": []string{"type"},
		"properties": object{"type": object{"enum": types}}, "allOf": each,
	}
}

// credentialTypeSchema describes a credential type's settings. No value can use
// a ${VAR} reference, because a credential names where its secrets come from.
func credentialTypeSchema(kind credentialType) object {
	schema := mappingSchema(credentialFields(kind), func(f field) object {
		if f.name == "secret_env" || f.name == "token_env" {
			// This is a variable name. An unquoted true or false is allowed
			// too, because ilune validate reads it as a name and only warns.
			return object{"anyOf": []any{
				object{"type": "string", "pattern": variablePattern.String()},
				object{"type": "boolean"},
			}}
		}
		return object{"type": scalar, "minLength": 1, "not": varText}
	})
	if kind.token {
		schema["oneOf"] = []any{
			object{"required": []string{"token_file"}}, object{"required": []string{"token_env"}},
		}
	}
	return schema
}
