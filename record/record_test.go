package record_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/ilunesec/ilune/record"
)

var (
	started = time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	created = time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
	yes     = true
	no      = false
)

const (
	unitApps  record.Unit = "applications/tenant"
	unitUsage record.Unit = "sign_in_activity/tenant"
)

// validLines is one valid line of every type.
func validLines() []record.Line {
	return []record.Line{
		record.Header{
			Type:      record.TypeHeader,
			Schema:    record.SchemaVersion,
			Connector: record.ConnectorInfo{ID: "entra", Version: "0.1.0"},
			Runtime:   "0.1.0",
			Source:    map[string]string{"tenant_id": "1111"},
			Scope:     []record.Unit{unitApps, unitUsage},
			StartedAt: started,
			Origin: &record.ScanOrigin{
				Hostname: "build-agent-03",
				CIJobURL: "https://github.com/acme/infra/actions/runs/123",
			},
		},
		record.Identity{
			Type:        record.TypeIdentity,
			Key:         "entra-app:2222",
			Unit:        unitApps,
			Kind:        "entra.application",
			Category:    record.CategoryApplication,
			DisplayName: "billing-export",
			SourceState: record.SourceStateEnabled,
			Origin:      record.OriginInternal,
			CreatedAt:   &created,
			Attributes:  map[string]any{"sign_in_audience": "AzureADMyOrg"},
		},
		record.Credential{
			Type:        record.TypeCredential,
			Key:         "entra-credential:2222/3333",
			Unit:        unitApps,
			Kind:        record.CredentialSecret,
			Holder:      record.Ref{Key: "entra-app:2222", RefKind: record.RefIdentity},
			Expiry:      "2027-03-01T00:00:00Z",
			State:       record.CredentialActive,
			Identifiers: map[string]string{"key_id": "3333"},
		},
		record.SecretEntry{
			Type:        record.TypeSecretEntry,
			Key:         "azure-kv-certificate:billing-vault/api-tls",
			Unit:        "certificates/billing-vault",
			Kind:        "azure.key_vault_certificate",
			Class:       record.ClassCertificate,
			Store:       record.Ref{Key: "azure-kv:billing-vault", RefKind: record.RefResource},
			DisplayName: "api-tls",
			CreatedAt:   &created,
			UpdatedAt:   &created,
			Expiry:      "2027-03-01T00:00:00Z",
			State:       record.CredentialActive,
			KeyInfo: &record.EntryKey{
				Algorithm: record.KeyRSA, Size: 2048, HardwareBacked: &no, Exportable: &no,
			},
			Certificate: &record.EntryCertificate{
				Subject: "CN=api.example.test", AltNames: []string{"api.example.test"},
				Issuer: "CN=Example CA", SignatureAlgorithm: "SHA256-RSA", Renewable: &yes,
				AutoRenew: &yes,
			},
			AccessScopes: []string{"azure-kv:billing-vault/certificates/api-tls", "azure-kv:billing-vault"},
			Attributes:   map[string]any{"content_type": "application/x-pkcs12"},
		},
		record.Relationship{
			Type: record.TypeRelationship,
			Key:  "entra-fic:2222/4444",
			Unit: unitApps,
			Rel:  record.RelFederatedWith,
			From: record.Ref{Key: "entra-app:2222"},
			To: record.Ref{
				Key:     "oidc-subject:https://issuer.example|repo:example/billing",
				RefKind: record.RefExternalSubject,
			},
		},
		record.Relationship{
			Type: record.TypeRelationship,
			Key:  "entra-owned-by:1111/2222/9999",
			Unit: unitApps,
			Rel:  record.RelOwnedBy,
			From: record.Ref{Key: "entra-app:2222"},
			To: record.Ref{
				Key:         "entra-object:1111/9999",
				RefKind:     record.RefHuman,
				DisplayName: "Ada Lovelace",
				Contact:     "ada@example.test",
			},
			Attributes: map[string]any{"basis": "owner"},
		},
		record.Usage{
			Type:       record.TypeUsage,
			Key:        "entra-object:1111/5555",
			Unit:       unitUsage,
			LastUsedAt: &created,
			Basis:      "sign_in",
			Window:     "P30D",
		},
		record.Coverage{
			Type:      record.TypeCoverage,
			Assertion: record.Assertion{Unit: unitApps, Status: record.StatusComplete},
		},
		record.Warning{
			Type:    record.TypeWarning,
			Code:    "throttled",
			Unit:    unitApps,
			Message: "the provider throttled requests",
			Count:   2,
		},
		record.Trailer{
			Type:    record.TypeTrailer,
			Records: map[record.Type]int{record.TypeIdentity: 1},
			Coverage: []record.Assertion{
				{Unit: unitApps, Status: record.StatusComplete},
				{Unit: unitUsage, Status: record.StatusSkipped, Reason: "permission_missing"},
				{
					Unit: "secrets/vault", Status: record.StatusFailed,
					Reason: record.ReasonUnreachable, Cause: record.CauseConnectionRefused,
				},
			},
			Warnings:   1,
			FinishedAt: started.Add(4 * time.Minute),
			Outcome:    record.OutcomeCompleteWithWarnings,
		},
	}
}

func compileSchema(tb testing.TB) *jsonschema.Schema {
	tb.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(record.JSONSchema()))
	if err != nil {
		tb.Fatalf("parse JSON Schema: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("v0.json", doc); err != nil {
		tb.Fatalf("add JSON Schema: %v", err)
	}
	schema, err := compiler.Compile("v0.json")
	if err != nil {
		tb.Fatalf("compile JSON Schema: %v", err)
	}
	return schema
}

func schemaAccepts(t *testing.T, schema *jsonschema.Schema, line []byte) bool {
	t.Helper()
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(line))
	if err != nil {
		return false
	}
	return schema.Validate(instance) == nil
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	schema := compileSchema(t)
	for _, want := range validLines() {
		t.Run(string(want.LineType()), func(t *testing.T) {
			var buf bytes.Buffer
			if err := record.NewEncoder(&buf).Encode(want); err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) || bytes.Count(buf.Bytes(), []byte("\n")) != 1 {
				t.Fatalf("Encode wrote %q, want exactly one line", buf.String())
			}
			if !schemaAccepts(t, schema, buf.Bytes()) {
				t.Errorf("JSON Schema rejects a line the encoder wrote: %s", buf.String())
			}
			got, err := record.Decode(buf.Bytes())
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("round trip changed the line\n got: %#v\nwant: %#v", got, want)
			}
		})
	}
}

// The schema requires these fields but lets them be null, and the encoder writes
// an empty map or list that was never made as null.
func TestEncodeDecodeEmptyNullableFields(t *testing.T) {
	schema := compileSchema(t)
	lines := []record.Line{
		record.Header{
			Type: record.TypeHeader, Schema: record.SchemaVersion,
			Connector: record.ConnectorInfo{ID: "entra", Version: "0.1.0"},
			Runtime:   "0.1.0", Scope: []record.Unit{unitApps}, StartedAt: started,
		},
		record.Trailer{Type: record.TypeTrailer, FinishedAt: started, Outcome: record.OutcomeFailed},
	}
	for _, want := range lines {
		t.Run(string(want.LineType()), func(t *testing.T) {
			data := encode(t, want)
			if !schemaAccepts(t, schema, data) {
				t.Errorf("JSON Schema rejects a line the encoder wrote: %s", data)
			}
			if got := decode(t, data); !reflect.DeepEqual(got, want) {
				t.Errorf("round trip changed the line\n got: %#v\nwant: %#v", got, want)
			}
		})
	}
}

// mutate returns the JSON of a valid line of the given type with one change applied.
func mutate(tb testing.TB, lineType record.Type, change func(map[string]any)) []byte {
	tb.Helper()
	for _, line := range validLines() {
		if line.LineType() != lineType {
			continue
		}
		data, err := json.Marshal(line)
		if err != nil {
			tb.Fatalf("marshal: %v", err)
		}
		var fields map[string]any
		if err := json.Unmarshal(data, &fields); err != nil {
			tb.Fatalf("unmarshal: %v", err)
		}
		change(fields)
		out, err := json.Marshal(fields)
		if err != nil {
			tb.Fatalf("marshal: %v", err)
		}
		return out
	}
	tb.Fatalf("no valid line of type %q", lineType)
	return nil
}

// unreachable changes a coverage line to say that the unit failed because its
// source could not be reached, for the given cause.
func unreachable[T ~string](cause T) func(map[string]any) {
	return func(fields map[string]any) {
		fields["status"], fields["reason"], fields["cause"] = "failed", "unreachable", string(cause)
	}
}

func set(field string, value any) func(map[string]any) {
	return func(fields map[string]any) { fields[field] = value }
}

func remove(field string) func(map[string]any) {
	return func(fields map[string]any) { delete(fields, field) }
}

// both applies two changes in turn.
func both(first, second func(map[string]any)) func(map[string]any) {
	return func(fields map[string]any) {
		first(fields)
		second(fields)
	}
}

// TestInvalidLinesAreRejected checks that the Go decoder and the published JSON
// Schema reject the same malformed lines.
func TestInvalidLinesAreRejected(t *testing.T) {
	schema := compileSchema(t)
	holder := func(kind string) map[string]any {
		return map[string]any{"key": "entra-app:2222", "ref_kind": kind}
	}
	tests := []struct {
		name     string
		lineType record.Type
		change   func(map[string]any)
		wantErr  string
	}{
		{"unsupported schema version", record.TypeHeader, set("schema", "1"), "not supported"},
		{"empty scope", record.TypeHeader, set("scope", []any{}), "at least one coverage unit"},
		{
			"missing connector id", record.TypeHeader,
			set("connector", map[string]any{"id": "", "version": "1"}), "connector.id is required",
		},
		{"missing start time", record.TypeHeader, remove("started_at"), "started_at is required"},
		{"missing source", record.TypeHeader, remove("source"), "source is required"},
		{"null scope", record.TypeHeader, set("scope", nil), "scope is required"},
		{"null warning count", record.TypeTrailer, set("warnings", nil), "warnings is required"},
		{"empty origin", record.TypeHeader, set("origin", map[string]any{}), "must name"},
		{
			"unknown origin field", record.TypeHeader,
			set("origin", map[string]any{"hostname": "a", "ip": "10.0.0.1"}), "unknown field",
		},
		{
			"hostname with a space", record.TypeHeader,
			set("origin", map[string]any{"hostname": "build agent"}), "origin.hostname",
		},
		{
			"hostname with a control character", record.TypeHeader,
			set("origin", map[string]any{"hostname": "agent\u001b[31m"}), "origin.hostname",
		},
		{
			"hostname too long", record.TypeHeader,
			set("origin", map[string]any{"hostname": strings.Repeat("a", 256)}), "origin.hostname",
		},
		{
			"job link is not http", record.TypeHeader,
			set("origin", map[string]any{"ci_job_url": "javascript:alert(1)"}), "origin.ci_job_url",
		},
		{
			"job link without a host", record.TypeHeader,
			set("origin", map[string]any{"ci_job_url": "https:///runs/1"}), "origin.ci_job_url",
		},
		{
			"job link too long", record.TypeHeader,
			set("origin", map[string]any{
				"ci_job_url": "https://ci.example/" + strings.Repeat("a", 2048),
			}),
			"origin.ci_job_url",
		},
		{
			"identity without name", record.TypeIdentity,
			remove("display_name"), "display_name is required",
		},
		{
			"identity name is null", record.TypeIdentity,
			set("display_name", nil), "display_name is required",
		},
		{"identity without agent flag", record.TypeIdentity, remove("agent"), "agent is required"},
		{"trailer without records", record.TypeTrailer, remove("records"), "records is required"},
		{"trailer without coverage", record.TypeTrailer, remove("coverage"), "coverage is required"},
		{"key without namespace", record.TypeIdentity, set("key", "2222"), "namespace:id"},
		{"key without id", record.TypeIdentity, set("key", "entra-app:"), "namespace:id"},
		{"key ends in a slash", record.TypeIdentity, set("key", "entra-object:t/"), "ends in a slash"},
		{"key is only a slash", record.TypeIdentity, set("key", "entra-scope:/"), "ends in a slash"},
		{
			"reference key ends in a slash", record.TypeRelationship,
			set("to", map[string]any{"key": "entra-object:t/", "ref_kind": "human"}), "to.key",
		},
		{
			"key past the length limit", record.TypeIdentity, set("key", keyOfLength(2049)),
			"key is 2049 bytes long, more than the limit of 2048",
		},
		{
			"reference key past the length limit", record.TypeRelationship,
			set("to", map[string]any{"key": keyOfLength(2049), "ref_kind": "human"}),
			"to.key is 2049 bytes long, more than the limit of 2048",
		},
		{
			"list attribute past the item limit", record.TypeIdentity,
			set("attributes", map[string]any{"tags": emptyTexts(10_001)}),
			"attributes.tags lists 10001 items, more than the limit of 10000",
		},
		{"unit without sub-scope", record.TypeIdentity, set("unit", "applications"), "kind/sub-scope"},
		{
			"record in a wildcard unit", record.TypeIdentity,
			set("unit", "applications/*"), "kind/sub-scope",
		},
		{"unknown category", record.TypeIdentity, set("category", "robot"), "category"},
		{"unknown source state", record.TypeIdentity, set("source_state", "gone"), "source_state"},
		{"unknown origin", record.TypeIdentity, set("origin", "mars"), "origin"},
		{"missing kind", record.TypeIdentity, set("kind", ""), "kind is required"},
		{"unknown field", record.TypeIdentity, set("secret_value", "x"), "unknown field"},
		{"unknown credential kind", record.TypeCredential, set("kind", "password"), "kind"},
		{"holder is a group", record.TypeCredential, set("holder", holder("group")), "holder.ref_kind"},
		{"expiry is not a timestamp", record.TypeCredential, set("expiry", "never"), "expiry"},
		{"unknown credential state", record.TypeCredential, set("state", "revoked"), "state"},
		{"secret entry without kind", record.TypeSecretEntry, set("kind", ""), "kind is required"},
		{
			"store is an identity", record.TypeSecretEntry,
			set("store", holder("identity")), "store.ref_kind",
		},
		{"store without key", record.TypeSecretEntry, set("store", map[string]any{"key": ""}), "store"},
		{
			"secret entry without name", record.TypeSecretEntry,
			set("display_name", ""), "display_name is required",
		},
		{"secret entry expiry", record.TypeSecretEntry, set("expiry", "soon"), "expiry"},
		{"secret entry state", record.TypeSecretEntry, set("state", "rotating"), "state"},
		{"secret entry value", record.TypeSecretEntry, set("value", "hunter2"), "unknown field"},
		{"secret entry without class", record.TypeSecretEntry, remove("class"), "class"},
		{"unknown entry class", record.TypeSecretEntry, set("class", "token"), "class"},
		{
			"key on a secret", record.TypeSecretEntry,
			both(set("class", "secret"), remove("certificate")), "key_info is set",
		},
		{"certificate on a key", record.TypeSecretEntry, set("class", "key"), "certificate is set"},
		{
			"unknown key algorithm", record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "rsa-hsm"}), "key_info.algorithm",
		},
		{
			"key without algorithm", record.TypeSecretEntry,
			set("key_info", map[string]any{"size": 2048}), "key_info.algorithm",
		},
		{
			"negative key size", record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "rsa", "size": -1}), "key_info.size",
		},
		{
			"curve on an RSA key", record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "rsa", "curve": "P-256"}), "key_info.curve",
		},
		{
			"empty alternative name", record.TypeSecretEntry,
			set("certificate", map[string]any{"alt_names": []any{""}}), "alt_names",
		},
		{
			"unknown certificate field", record.TypeSecretEntry,
			set("certificate", map[string]any{"private_key": "x"}), "unknown field",
		},
		{
			"access scope is not a key", record.TypeSecretEntry,
			set("access_scopes", []any{"billing-vault"}), "access_scopes[0]",
		},
		{
			"access on a trust", record.TypeRelationship,
			set("access", []any{"secret"}), "access is set",
		},
		{"empty access on a trust", record.TypeRelationship, set("access", []any{}), "access is set"},
		{"null access", record.TypeRelationship, set("access", nil), "access is null"},
		{"null key", record.TypeSecretEntry, set("key_info", nil), "key_info is null"},
		{"null certificate", record.TypeSecretEntry, set("certificate", nil), "certificate is null"},
		{"null scopes", record.TypeSecretEntry, set("access_scopes", nil), "access_scopes is null"},
		{
			"too many access scopes", record.TypeSecretEntry,
			set("access_scopes", scopeList(10_001)),
			"access_scopes lists 10001 scopes, more than the limit of 10000",
		},
		{
			"too many earlier scopes", record.TypeSecretEntry,
			both(set("inherited_access_unread", true),
				set("earlier_access_scopes", scopeList(10_001))),
			"earlier_access_scopes lists 10001 scopes, more than the limit of 10000",
		},
		{
			"access scope listed twice", record.TypeSecretEntry,
			set("access_scopes", []any{"azure-kv:billing-vault", "azure-kv:billing-vault"}),
			`access_scopes[1] "azure-kv:billing-vault" is listed more than once`,
		},
		{
			"earlier scope listed twice", record.TypeSecretEntry,
			both(set("inherited_access_unread", true),
				set("earlier_access_scopes", []any{"azure-kv:billing-vault", "azure-kv:billing-vault"})),
			`earlier_access_scopes[1] "azure-kv:billing-vault" is listed more than once`,
		},
		{
			"earlier scopes without the unread flag", record.TypeSecretEntry,
			set("earlier_access_scopes", []any{"azure-kv:billing-vault"}),
			"inherited_access_unread is not",
		},
		{
			"earlier scopes with the unread flag false", record.TypeSecretEntry,
			both(set("inherited_access_unread", false),
				set("earlier_access_scopes", []any{"azure-kv:billing-vault"})),
			"inherited_access_unread is not",
		},
		{
			"earlier scope is not a key", record.TypeSecretEntry,
			both(set("inherited_access_unread", true),
				set("earlier_access_scopes", []any{"billing-vault"})),
			`earlier_access_scopes[0] "billing-vault" is not a key`,
		},
		{
			"unread flag is not a boolean", record.TypeSecretEntry,
			set("inherited_access_unread", "yes"), "inherited_access_unread",
		},
		{
			"null earlier scopes", record.TypeSecretEntry,
			set("earlier_access_scopes", nil), "earlier_access_scopes is null",
		},
		{"null creation time", record.TypeSecretEntry, set("created_at", nil), "created_at is null"},
		{
			"null inside the key", record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "ec", "curve": nil}), "key_info holds a null",
		},
		{
			"null store name", record.TypeSecretEntry,
			set("store", map[string]any{"key": "a:s", "ref_kind": "resource", "display_name": nil}),
			"store holds a null",
		},
		{
			"unknown access class", record.TypeRelationship,
			both(set("rel", "has_permission"), set("access", []any{"value"})), "access[0]",
		},
		{"unknown relationship type", record.TypeRelationship, set("rel", "stores"), "rel"},
		{
			"target without ref kind", record.TypeRelationship,
			set("to", map[string]any{"key": "entra-app:2222"}), "to.ref_kind",
		},
		{
			"source without key", record.TypeRelationship,
			set("from", map[string]any{"key": ""}), "from.key",
		},
		{"usage without basis", record.TypeUsage, set("basis", ""), "basis is required"},
		{"usage without window", record.TypeUsage, set("window", ""), "window is required"},
		{"unknown coverage status", record.TypeCoverage, set("status", "done"), "status"},
		{"skipped without reason", record.TypeCoverage, set("status", "skipped"), "reason is required"},
		{
			"unknown account state", record.TypeRelationship,
			set("to", map[string]any{"key": "entra-object:1", "ref_kind": "human", "account_state": "away"}),
			"to.account_state",
		},
		{
			"account state on a non-human reference", record.TypeRelationship,
			set("to", map[string]any{
				"key": "entra-object:1", "ref_kind": "identity", "account_state": "disabled",
			}),
			"to.account_state",
		},
		{"warning without code", record.TypeWarning, set("code", ""), "code is required"},
		{"warning with zero count", record.TypeWarning, set("count", 0), "at least 1"},
		{"warning with bad unit", record.TypeWarning, set("unit", "Bad Unit"), "kind/sub-scope"},
		{
			"attribute list with a number", record.TypeIdentity,
			set("attributes", map[string]any{"tags": []any{"a", 1}}), "text only",
		},
		{
			"unknown account state in an attribute reference", record.TypeIdentity,
			set("attributes", map[string]any{"owner": map[string]any{
				"key": "entra-object:1", "ref_kind": "human", "account_state": "away",
			}}),
			"attributes.owner.account_state",
		},
		{
			"empty account state in an attribute reference", record.TypeIdentity,
			set("attributes", map[string]any{"owner": map[string]any{
				"key": "entra-object:1", "ref_kind": "human", "account_state": "",
			}}),
			"attributes.owner.account_state",
		},
		{
			"account state on a non-human attribute reference", record.TypeIdentity,
			set("attributes", map[string]any{"app": map[string]any{
				"key": "entra-app:2222", "ref_kind": "identity", "account_state": "enabled",
			}}),
			"attributes.app.account_state",
		},
		{
			"account state that is not text in an attribute reference", record.TypeIdentity,
			set("attributes", map[string]any{"owner": map[string]any{
				"key": "entra-object:1", "ref_kind": "human", "account_state": true,
			}}),
			"attributes.owner.account_state",
		},
		{
			"attribute object that is not a reference", record.TypeIdentity,
			set("attributes", map[string]any{"nested": map[string]any{"a": "b"}}),
			"attributes.nested",
		},
		{
			"connector field in another case", record.TypeHeader,
			set("connector", map[string]any{"Id": "entra", "version": "1"}),
			`connector: unknown field "Id"`,
		},
		{
			"reference field in another case", record.TypeRelationship,
			set("from", map[string]any{"keY": "entra-app:2222"}), `from: unknown field "keY"`,
		},
		{
			"top-level field twice in two cases", record.TypeIdentity,
			set("Key", "entra-app:9999"), `unknown field "Key"`,
		},
		{"embedded field in another case", record.TypeCoverage, set("Status", "failed"), "Status"},
		{
			"key info field in another case", record.TypeSecretEntry,
			set("key_info", map[string]any{"Algorithm": "rsa"}), `key_info: unknown field`,
		},
		{
			"trailer assertion field in another case", record.TypeTrailer,
			set("coverage", []any{map[string]any{"unit": "applications/tenant", "STATUS": "complete"}}),
			`coverage: unknown field "STATUS"`,
		},
		{"unknown outcome", record.TypeTrailer, set("outcome", "fine"), "outcome"},
		{"negative warnings", record.TypeTrailer, set("warnings", -1), "0 or more"},
		{
			"negative record count", record.TypeTrailer,
			set("records", map[string]any{"identity": -1}), "0 or more",
		},
		{
			"trailer assertion without reason", record.TypeTrailer,
			set("coverage", []any{map[string]any{"unit": "applications/tenant", "status": "failed"}}),
			"reason is required",
		},
		{
			"empty host name", record.TypeHeader,
			set("origin", map[string]any{"hostname": "", "ci_job_url": "https://ci.example/1"}),
			`"origin.hostname" is empty`,
		},
		{
			"empty job link", record.TypeHeader,
			set("origin", map[string]any{"hostname": "agent", "ci_job_url": ""}),
			`"origin.ci_job_url" is empty`,
		},
		{"empty coverage reason", record.TypeCoverage, set("reason", ""), `"reason" is empty`},
		{
			"empty trailer assertion reason", record.TypeTrailer,
			set("coverage", []any{map[string]any{
				"unit": "applications/tenant", "status": "complete", "reason": "",
			}}),
			`"coverage[0].reason" is empty`,
		},
		{"empty cause", record.TypeCoverage, unreachable(""), `"cause" is empty`},
		{"unknown cause", record.TypeCoverage, unreachable("dial tcp 10.0.0.1:8200"), "cause"},
		{
			"cause on a complete unit", record.TypeCoverage,
			both(unreachable(record.CauseDNS), set("status", "complete")), "not allowed",
		},
		{
			"cause with another reason", record.TypeCoverage,
			both(unreachable(record.CauseDNS), set("reason", "provider_error")),
			`allowed only when reason is "unreachable"`,
		},
		{
			"cause without a reason", record.TypeCoverage,
			both(unreachable(record.CauseDNS), remove("reason")), "reason is required",
		},
		{
			"unknown trailer assertion cause", record.TypeTrailer,
			set("coverage", []any{map[string]any{
				"unit": "secrets/vault", "status": "failed", "reason": "unreachable",
				"cause": "no such host vault.internal",
			}}),
			"coverage[0].cause",
		},
		{"empty warning unit", record.TypeWarning, set("unit", ""), `"unit" is empty`},
		{
			"empty source ref kind", record.TypeRelationship,
			set("from", map[string]any{"key": "entra-app:2222", "ref_kind": ""}),
			`"from.ref_kind" is empty`,
		},
		{
			"empty source account state", record.TypeRelationship,
			set("from", map[string]any{"key": "entra-app:2222", "account_state": ""}),
			`"from.account_state" is empty`,
		},
		{
			"source account state", record.TypeRelationship,
			set("from", map[string]any{"key": "entra-app:2222", "account_state": "enabled"}),
			"from.account_state is set",
		},
		{
			"unknown source ref kind", record.TypeRelationship,
			set("from", map[string]any{"key": "entra-app:2222", "ref_kind": "bogus"}),
			"from.ref_kind",
		},
		{
			"empty account state", record.TypeCredential,
			set("holder", map[string]any{
				"key": "entra-app:2222", "ref_kind": "identity", "account_state": "",
			}),
			`"holder.account_state" is empty`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := mutate(t, tt.lineType, tt.change)
			_, err := record.Decode(line)
			if err == nil {
				t.Fatalf("Decode accepted an invalid line: %s", line)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Decode error = %q, want it to contain %q", err, tt.wantErr)
			}
			if schemaAccepts(t, schema, line) {
				t.Errorf("JSON Schema accepts a line the decoder rejects: %s", line)
			}
		})
	}
}

func TestEntryAccessAndCurvesAreAccepted(t *testing.T) {
	schema := compileSchema(t)
	for name, line := range map[string][]byte{
		"grant that gives access": mutate(t, record.TypeRelationship,
			both(set("rel", "has_permission"), set("access", []any{"secret", "certificate"}))),
		"curve on an EC key": mutate(t, record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "ec", "curve": "P-256"})),
		// An empty curve means none, for the decoder and the schema alike.
		"empty curve on an RSA key": mutate(t, record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "rsa", "curve": ""})),
		"empty curve on an EC key": mutate(t, record.TypeSecretEntry,
			set("key_info", map[string]any{"algorithm": "ec", "curve": ""})),
	} {
		if _, err := record.Decode(line); err != nil {
			t.Errorf("%s: Decode refused it: %v", name, err)
		}
		if !schemaAccepts(t, schema, line) {
			t.Errorf("%s: JSON Schema refused it: %s", name, line)
		}
	}
}

func TestEmptyTextTheSchemaAllowsIsAccepted(t *testing.T) {
	schema := compileSchema(t)
	for name, line := range map[string][]byte{
		"empty attribute": mutate(t, record.TypeIdentity,
			set("attributes", map[string]any{"note": "", "tags": []any{""}})),
		"empty source value": mutate(t, record.TypeHeader, set("source", map[string]any{"a": ""})),
		"empty reference name": mutate(t, record.TypeRelationship,
			set("from", map[string]any{"key": "entra-app:2222", "display_name": ""})),
		"empty identity name": mutate(t, record.TypeIdentity, set("display_name", "")),
	} {
		if _, err := record.Decode(line); err != nil {
			t.Errorf("%s: Decode refused it: %v", name, err)
		}
		if !schemaAccepts(t, schema, line) {
			t.Errorf("%s: JSON Schema refused it: %s", name, line)
		}
	}
}

func TestEntryScopesFromAnEarlierReadAreAccepted(t *testing.T) {
	schema := compileSchema(t)
	for name, line := range map[string][]byte{
		"unread with nothing kept": mutate(t, record.TypeSecretEntry,
			set("inherited_access_unread", true)),
		"unread with a kept scope": mutate(t, record.TypeSecretEntry,
			both(set("inherited_access_unread", true),
				set("earlier_access_scopes", []any{"azure-kv:billing-vault"}))),
		"read, with an empty list": mutate(t, record.TypeSecretEntry,
			set("earlier_access_scopes", []any{})),
	} {
		if _, err := record.Decode(line); err != nil {
			t.Errorf("%s: Decode refused it: %v", name, err)
		}
		if !schemaAccepts(t, schema, line) {
			t.Errorf("%s: JSON Schema refused it: %s", name, line)
		}
	}
}

// JSON Schema cannot compare two lists, so only the decoder checks this.
func TestEarlierScopeOutsideAccessScopesIsRejected(t *testing.T) {
	line := mutate(t, record.TypeSecretEntry, both(set("inherited_access_unread", true),
		set("earlier_access_scopes", []any{"azure-scope:/providers/microsoft.management/x"})))
	_, err := record.Decode(line)
	if err == nil || !strings.Contains(err.Error(), "is not one of access_scopes") {
		t.Errorf("Decode error = %v, want an earlier scope outside access_scopes refused", err)
	}
}

func TestHeaderScopeAcceptsFanoutKinds(t *testing.T) {
	schema := compileSchema(t)
	line := mutate(t, record.TypeHeader,
		set("scope", []any{"applications/tenant", "secrets/*"}))
	if _, err := record.Decode(line); err != nil {
		t.Errorf("Decode refused a fan-out scope: %v", err)
	}
	if !schemaAccepts(t, schema, line) {
		t.Errorf("JSON Schema refused a fan-out scope: %s", line)
	}
}

// A header may leave out its origin, or report only one of its fields. The job
// links that the CLI builds for each CI system are accepted.
func TestHeaderOriginIsOptional(t *testing.T) {
	schema := compileSchema(t)
	for name, change := range map[string]func(map[string]any){
		"no origin":     remove("origin"),
		"hostname only": set("origin", map[string]any{"hostname": "LAPTOP-7Q2.corp.example"}),
		"GitLab job": set("origin",
			map[string]any{"ci_job_url": "https://gitlab.example:8443/g/p/-/jobs/9"}),
		"Azure Pipelines build": set("origin", map[string]any{
			"ci_job_url": "https://dev.azure.com/acme/Infra%20Team/_build/results?buildId=42",
		}),
		"longest hostname": set("origin", map[string]any{"hostname": strings.Repeat("a", 255)}),
	} {
		line := mutate(t, record.TypeHeader, change)
		if _, err := record.Decode(line); err != nil {
			t.Errorf("%s: Decode refused the header: %v", name, err)
		}
		if !schemaAccepts(t, schema, line) {
			t.Errorf("%s: JSON Schema refused the header: %s", name, line)
		}
	}
}

// A key's ID may contain slashes, such as those of a URL, but must not end in
// one.
func TestKeyAcceptsSegmentedIDs(t *testing.T) {
	schema := compileSchema(t)
	for _, key := range []string{
		"entra-app:2222",
		"entra-object:tenant/1111",
		"entra-scope:tenant",
		"entra-scope:tenant/administrativeUnits/3333",
		"azure-resource:/subscriptions/s/resourcegroups/g/providers/microsoft.keyvault/vaults/v",
		"aws-secret:arn:aws:secretsmanager:eu-west-1:123:secret:db-AbCdEf",
		"oidc-subject:https://token.actions.githubusercontent.com|repo:acme/app:ref:main",
		"gcp-secret-grant:projects/p/secrets/s/roles/viewer/sa@p.iam.gserviceaccount.com",
	} {
		line := mutate(t, record.TypeIdentity, set("key", key))
		if _, err := record.Decode(line); err != nil {
			t.Errorf("Decode refused key %q: %v", key, err)
		}
		if !schemaAccepts(t, schema, line) {
			t.Errorf("JSON Schema refused key %q", key)
		}
	}
}

func keyOfLength(length int) string {
	const namespace = "entra-app:"
	return namespace + strings.Repeat("a", length-len(namespace))
}

// emptyTexts returns count empty strings as []any, as JSON decodes them.
func emptyTexts(count int) []any {
	texts := make([]any, count)
	for i := range texts {
		texts[i] = ""
	}
	return texts
}

// A connector gives a list as []string and a decoded line as []any, so both are
// checked.
func TestKeyAndListAtTheirLimitsAreAccepted(t *testing.T) {
	schema := compileSchema(t)
	line := mutate(t, record.TypeIdentity, both(set("key", keyOfLength(record.MaxKeyLength)),
		set("attributes", map[string]any{"tags": emptyTexts(record.MaxListItems)})))
	if _, err := record.Decode(line); err != nil {
		t.Errorf("Decode refused a key and a list at their limits: %v", err)
	}
	if !schemaAccepts(t, schema, line) {
		t.Error("JSON Schema refused a key and a list at their limits")
	}
	identity := validLines()[1].(record.Identity)
	identity.Attributes = map[string]any{"tags": make([]string, record.MaxListItems)}
	if err := identity.Validate(); err != nil {
		t.Errorf("Validate refused a connector's list at the limit: %v", err)
	}
	identity.Attributes = map[string]any{"tags": make([]string, record.MaxListItems+1)}
	want := "attributes.tags lists 10001 items, more than the limit of 10000"
	if err := identity.Validate(); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Validate error = %v for a connector's list past the limit, want %q", err, want)
	}
}

// Text longer than the runtime writes is still valid, so an uploaded file is
// never refused for its length. Bounded cuts it, counting characters rather
// than bytes.
func TestLongTextIsValidAndBounded(t *testing.T) {
	schema := compileSchema(t)
	long := strings.Repeat("é", record.MaxTextLength+5)
	line := mutate(t, record.TypeIdentity, func(fields map[string]any) {
		fields["display_name"] = long
		fields["attributes"] = map[string]any{
			"note": long, "tags": []any{long}, "enabled": true, "count": 3,
			"owner": map[string]any{
				"key": "entra-object:1", "ref_kind": "human",
				"display_name": long, "contact": long,
			},
		}
	})
	decoded, err := record.Decode(line)
	if err != nil {
		t.Fatalf("Decode refused long text: %v", err)
	}
	if !schemaAccepts(t, schema, line) {
		t.Error("JSON Schema refused long text")
	}
	identity, _ := record.Bounded(decoded).(record.Identity)
	owner, _ := identity.Attributes["owner"].(map[string]any)
	tags, _ := identity.Attributes["tags"].([]any)
	for name, text := range map[string]any{
		"display_name": identity.DisplayName, "note": identity.Attributes["note"],
		"tag": tags[0], "owner.display_name": owner["display_name"], "owner.contact": owner["contact"],
	} {
		if got := utf8.RuneCountInString(text.(string)); got != record.MaxTextLength {
			t.Errorf("%s has %d characters after Bounded, want %d", name, got, record.MaxTextLength)
		}
	}
	original, _ := decoded.(record.Identity)
	if utf8.RuneCountInString(original.DisplayName) != record.MaxTextLength+5 {
		t.Error("Bounded changed the caller's line")
	}
}

func TestBoundedTruncatesEveryRecordsText(t *testing.T) {
	long := strings.Repeat("x", record.MaxTextLength+1)
	ref := record.Ref{Key: "a:1", RefKind: record.RefHuman, DisplayName: long, Contact: long}
	lines := []record.Line{
		record.Credential{Holder: ref, Identifiers: map[string]string{"key_id": long}},
		record.SecretEntry{Store: ref, DisplayName: long},
		record.SecretEntry{KeyInfo: &record.EntryKey{Curve: long}},
		record.SecretEntry{Certificate: &record.EntryCertificate{Subject: long}},
		record.SecretEntry{Certificate: &record.EntryCertificate{Issuer: long}},
		record.SecretEntry{Certificate: &record.EntryCertificate{SignatureAlgorithm: long}},
		record.SecretEntry{Certificate: &record.EntryCertificate{AltNames: []string{"a", long}}},
		record.Relationship{From: ref, To: ref, Attributes: map[string]any{"n": []string{long}}},
		record.Warning{Message: long},
	}
	for _, line := range lines {
		data, err := json.Marshal(record.Bounded(line))
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if strings.Contains(string(data), long) {
			t.Errorf("%T kept text longer than %d characters", line, record.MaxTextLength)
		}
	}
}

func TestUnitKind(t *testing.T) {
	for unit, want := range map[record.Unit]string{
		"secrets/0f1e2d3c-aaaa-bbbb-cccc-000000000001": "secrets",
		"applications/tenant":                          "applications",
		"secrets/*":                                    "secrets",
	} {
		if got := unit.Kind(); got != want {
			t.Errorf("%q.Kind() = %q, want %q", unit, got, want)
		}
	}
}

// DeriveOutcome would count a repeated unit twice. JSON Schema cannot express
// "unique by unit", so only the decoder checks it.
func TestTrailerRejectsRepeatedUnits(t *testing.T) {
	assertion := map[string]any{"unit": "applications/tenant", "status": "complete"}
	line := mutate(t, record.TypeTrailer, set("coverage", []any{assertion, assertion}))
	if _, err := record.Decode(line); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("Decode error = %v, want one about a unit asserted twice", err)
	}
}

func TestDecodeRejectsMalformedInput(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		wantErr string
	}{
		{"not JSON", `{"type":`, "decode stream line"},
		{"empty line", ``, "decode stream line"},
		{"missing type", `{"key":"entra-app:1"}`, `unknown type ""`},
		{"unknown type", `{"type":"finding"}`, `unknown type "finding"`},
		{"wrong field type", `{"type":"warning","count":"two"}`, "decode warning line"},
		{
			"trailing value",
			`{"type":"warning","code":"c","message":"m","count":1} {"type":"warning"}`,
			"after top-level value",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := record.Decode([]byte(tt.line))
			if err == nil {
				t.Fatal("Decode accepted malformed input")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	err := record.Identity{}.Validate()
	if err == nil {
		t.Fatal("Validate accepted an empty identity")
	}
	wants := []string{"type is", "key", "unit", "kind", "category", "source_state", "origin"}
	for _, want := range wants {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// The error must stay short and still say what is wrong, even with many invalid
// values under long field names.
func TestDecodeBoundsItsError(t *testing.T) {
	name := strings.Repeat("é", 2048)
	badList := make([]any, 2000)
	badRef := map[string]any{"key": "entra-object:t/1", "ref_kind": "identity"}
	badAccess := make([]any, 2000)
	for i := range badList {
		badList[i] = i
		badRef[fmt.Sprintf("f%d", i)] = "x"
		badAccess[i] = "nothing"
	}
	tooLong := strings.Repeat("é", 65)
	tests := map[string]struct {
		line       []byte
		want       string
		quotesName bool
	}{
		"list attribute": {mutate(t, record.TypeIdentity,
			set("attributes", map[string]any{name: badList})), "a list attribute holds text only", true},
		"reference attribute": {mutate(t, record.TypeIdentity,
			set("attributes", map[string]any{name: badRef})), "not a reference field", true},
		"list field": {mutate(t, record.TypeRelationship,
			both(set("rel", "has_permission"), set("access", badAccess))), "want one of", false},
		"unknown type":  {[]byte(`{"type": "` + name + `"}`), "unknown type", true},
		"unknown field": {mutate(t, record.TypeIdentity, set(name, 1)), "unknown field", false},
	}
	for label, tt := range tests {
		t.Run(label, func(t *testing.T) {
			_, err := record.Decode(tt.line)
			if err == nil {
				t.Fatal("Decode accepted the line")
			}
			text := err.Error()
			if len(text) > 4096 || !strings.Contains(text, tt.want) {
				t.Errorf("error is %d bytes, want at most 4096 saying %q: %.300q", len(text), tt.want,
					text)
			}
			if tt.quotesName && (!strings.Contains(text, "é…") || strings.Contains(text, tooLong)) {
				t.Errorf("error %.300q does not cut the name at 64 characters", text)
			}
		})
	}
}

// Only ten problems are kept. This checks that limit, and that the same line
// always gets the same error.
func TestValidateCountsTheProblemsItLeavesOut(t *testing.T) {
	invalid := func(n int) []byte {
		attributes := map[string]any{}
		for i := range n {
			attributes[fmt.Sprintf("a%02d", i)] = []any{true}
		}
		return mutate(t, record.TypeIdentity, set("attributes", attributes))
	}
	_, ten := record.Decode(invalid(10))
	_, eleven := record.Decode(invalid(11))
	if ten == nil || strings.Contains(ten.Error(), "more") {
		t.Errorf("ten problems: %v", ten)
	}
	if eleven == nil || !strings.HasSuffix(eleven.Error(), "; and 1 more") ||
		strings.Contains(eleven.Error(), "a10") {
		t.Errorf("eleven problems: %v", eleven)
	}
	_, again := record.Decode(invalid(11))
	if again == nil || eleven == nil || again.Error() != eleven.Error() {
		t.Errorf("the same line got two errors:\n%v\n%v", eleven, again)
	}
}

func TestCredentialExpiryForms(t *testing.T) {
	expiries := []string{record.ExpiryNone, record.ExpiryUnknown, "2027-03-01T00:00:00+02:00"}
	for _, expiry := range expiries {
		line := mutate(t, record.TypeCredential, set("expiry", expiry))
		if _, err := record.Decode(line); err != nil {
			t.Errorf("Decode rejected expiry %q: %v", expiry, err)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestEncodeErrors(t *testing.T) {
	t.Run("invalid line is not written", func(t *testing.T) {
		var buf bytes.Buffer
		if err := record.NewEncoder(&buf).Encode(record.Warning{}); err == nil {
			t.Fatal("Encode accepted an invalid line")
		}
		if buf.Len() != 0 {
			t.Errorf("Encode wrote %q for an invalid line", buf.String())
		}
	})
	t.Run("write failure is reported", func(t *testing.T) {
		err := record.NewEncoder(failingWriter{}).Encode(validLines()[0])
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Errorf("error = %v, want it to wrap the write failure", err)
		}
	})
}

func TestDeriveOutcome(t *testing.T) {
	const (
		required record.Unit = "applications/tenant"
		second   record.Unit = "service_principals/tenant"
		optional record.Unit = "sign_in_activity/tenant"
	)
	isRequired := func(u record.Unit) bool { return u != optional }
	assert := func(u record.Unit, s record.Status) record.Assertion {
		return record.Assertion{Unit: u, Status: s, Reason: "test"}
	}
	tests := []struct {
		name       string
		assertions []record.Assertion
		warnings   int
		cancelled  bool
		want       record.Outcome
	}{
		{
			name: "everything complete",
			assertions: []record.Assertion{
				assert(required, record.StatusComplete), assert(optional, record.StatusComplete),
			},
			want: record.OutcomeComplete,
		},
		{
			name:       "complete but a warning was raised",
			assertions: []record.Assertion{assert(required, record.StatusComplete)},
			warnings:   1,
			want:       record.OutcomeCompleteWithWarnings,
		},
		{
			name: "optional unit skipped",
			assertions: []record.Assertion{
				assert(required, record.StatusComplete), assert(optional, record.StatusSkipped),
			},
			want: record.OutcomeCompleteWithWarnings,
		},
		{
			name: "one required unit failed, another complete",
			assertions: []record.Assertion{
				assert(required, record.StatusFailed), assert(second, record.StatusComplete),
			},
			want: record.OutcomePartial,
		},
		{
			name: "required unit partial, optional complete",
			assertions: []record.Assertion{
				assert(required, record.StatusPartial), assert(optional, record.StatusComplete),
			},
			want: record.OutcomePartial,
		},
		{
			name: "nothing complete",
			assertions: []record.Assertion{
				assert(required, record.StatusFailed), assert(optional, record.StatusSkipped),
			},
			want: record.OutcomeFailed,
		},
		{name: "no assertions", want: record.OutcomeFailed},
		{
			name:       "cancelled wins over complete",
			assertions: []record.Assertion{assert(required, record.StatusComplete)},
			cancelled:  true,
			want:       record.OutcomeCancelled,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := record.DeriveOutcome(tt.assertions, isRequired, tt.warnings, tt.cancelled)
			if got != tt.want {
				t.Errorf("DeriveOutcome = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHumanReferenceCarriesAccountState(t *testing.T) {
	schema := compileSchema(t)
	line := mutate(t, record.TypeRelationship, set("to", map[string]any{
		"key": "entra-object:1", "ref_kind": "human", "account_state": "disabled",
	}))
	decoded, err := record.Decode(line)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !schemaAccepts(t, schema, line) {
		t.Error("JSON Schema refused an account state")
	}
	if rel, _ := decoded.(record.Relationship); rel.To.AccountState != record.AccountDisabled {
		t.Errorf("account state = %q, want disabled", rel.To.AccountState)
	}
}

func TestHumanAttributeReferenceCarriesAccountState(t *testing.T) {
	schema := compileSchema(t)
	var identity record.Identity
	for _, line := range validLines() {
		if valid, ok := line.(record.Identity); ok {
			identity = valid
		}
	}
	identity.Attributes = map[string]any{"owner": record.Ref{
		Key: "entra-object:1", RefKind: record.RefHuman, AccountState: record.AccountDeleted,
	}}
	var buf bytes.Buffer
	if err := record.NewEncoder(&buf).Encode(identity); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := record.Decode(buf.Bytes())
	if err != nil {
		t.Fatalf("Decode refused a line Encode wrote: %v", err)
	}
	if !schemaAccepts(t, schema, buf.Bytes()) {
		t.Error("JSON Schema refused an account state in an attribute reference")
	}
	decodedIdentity, _ := decoded.(record.Identity)
	owner, _ := decodedIdentity.Attributes["owner"].(map[string]any)
	if owner["account_state"] != string(record.AccountDeleted) {
		t.Errorf("owner = %v, want account_state deleted", owner)
	}
}

// A reference built as a map writes an empty account state, which Decode and
// the schema refuse, so Encode refuses it too.
func TestEncodeRefusesAnEmptyAccountStateInAnAttributeReference(t *testing.T) {
	for _, line := range validLines() {
		identity, ok := line.(record.Identity)
		if !ok {
			continue
		}
		identity.Attributes = map[string]any{"owner": map[string]any{
			"key": "entra-object:1", "ref_kind": "human", "account_state": "",
		}}
		err := record.NewEncoder(io.Discard).Encode(identity)
		if err == nil || !strings.Contains(err.Error(), "attributes.owner.account_state") {
			t.Errorf("Encode error = %v, want one naming attributes.owner.account_state", err)
		}
	}
}

// The published schema and record.Rels must list the same relationship types,
// so adding one to only one of them fails here.
func TestSchemaListsEveryRelationshipType(t *testing.T) {
	var schema struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Enum []record.Rel `json:"enum"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(record.JSONSchema(), &schema); err != nil {
		t.Fatalf("decode the schema: %v", err)
	}
	got := schema.Defs["relationship"].Properties["rel"].Enum
	if !slices.Equal(got, record.Rels) {
		t.Errorf("schema relationship types = %v, want %v", got, record.Rels)
	}
}

func scopeList(n int) []any {
	scopes := make([]any, n)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("azure-scope:/providers/microsoft.management/managementgroups/g%d", i)
	}
	return scopes
}

// atScopeLimit is the entry that makes the decoder do the most work on scopes.
// It lists the most scopes allowed, and lists them all again, in reverse order,
// as kept from an earlier read.
func atScopeLimit(tb testing.TB) []byte {
	tb.Helper()
	scopes := scopeList(10_000)
	earlier := slices.Clone(scopes)
	slices.Reverse(earlier)
	return mutate(tb, record.TypeSecretEntry, both(set("inherited_access_unread", true),
		both(set("access_scopes", scopes), set("earlier_access_scopes", earlier))))
}

// There is no time limit here, because it would fail under the race detector
// that CI runs. BenchmarkDecodeEntryAtTheScopeLimit shows that the line decodes
// in well under a second.
func TestEntryAtTheScopeLimitIsAccepted(t *testing.T) {
	line := atScopeLimit(t)
	if _, err := record.Decode(line); err != nil {
		t.Fatalf("Decode refused an entry at the scope limit: %v", err)
	}
	if !schemaAccepts(t, compileSchema(t), line) {
		t.Error("JSON Schema refused an entry at the scope limit")
	}
}

func TestDecodeNamesTheSameBadFieldEveryTime(t *testing.T) {
	line := mutate(t, record.TypeIdentity, both(set("Kind", "x"), set("Unit", "y")))
	_, first := record.Decode(line)
	if first == nil {
		t.Fatal("Decode accepted field names in another case")
	}
	for range 20 {
		if _, err := record.Decode(line); err == nil || err.Error() != first.Error() {
			t.Fatalf("the same line got two errors:\n%v\n%v", first, err)
		}
	}
}

func BenchmarkDecodeEntryAtTheScopeLimit(b *testing.B) {
	line := atScopeLimit(b)
	for b.Loop() {
		if _, err := record.Decode(line); err != nil {
			b.Fatal(err)
		}
	}
}
