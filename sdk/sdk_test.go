package sdk_test

import (
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

func validMetadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "example",
		DisplayName: "Example",
		Version:     "0.1.0",
		Namespaces:  []string{"example-app"},
		SignIn: sdk.SignIn{
			AuthMethods: []string{"test"},
			Audiences:   map[string]string{"*.vault.azure.net": "https://vault.azure.net"},
		},
		IdentityKinds: []string{"example.app"},
		Units: []sdk.UnitKind{
			{ID: "apps", SubScope: "tenant", Produces: []record.Type{record.TypeIdentity}},
		},
		Config: []sdk.ConfigField{{Name: "tenant_id", Required: true}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {"audience": sdk.AttrString},
		},
	}
}

func TestMetadataValidate(t *testing.T) {
	if err := validMetadata().Validate(); err != nil {
		t.Fatalf("Validate rejected valid metadata: %v", err)
	}
	unit := func(change func(*sdk.UnitKind)) func(*sdk.Metadata) {
		return func(m *sdk.Metadata) { change(&m.Units[0]) }
	}
	tests := []struct {
		name    string
		change  func(*sdk.Metadata)
		wantErr string
	}{
		{"upper-case id", func(m *sdk.Metadata) { m.ID = "Example" }, "id"},
		{"missing version", func(m *sdk.Metadata) { m.Version = "" }, "version are required"},
		{"no namespaces", func(m *sdk.Metadata) { m.Namespaces = nil }, "at least one key namespace"},
		{
			"namespace with a colon", func(m *sdk.Metadata) { m.Namespaces = []string{"a:b"} },
			`namespace "a:b"`,
		},
		{"no units", func(m *sdk.Metadata) { m.Units = nil }, "at least one coverage unit kind"},
		{"unit without sub-scope", unit(func(u *sdk.UnitKind) { u.SubScope = "" }), "sub-scope"},
		{
			"unit with a slashed sub-scope",
			unit(func(u *sdk.UnitKind) { u.SubScope = "a/b" }), "sub-scope",
		},
		{
			"unit with a capital sub-scope",
			unit(func(u *sdk.UnitKind) { u.SubScope = "Tenant" }), "sub-scope",
		},
		{
			"unit that produces nothing", unit(func(u *sdk.UnitKind) { u.Produces = nil }),
			"produces no record types",
		},
		{
			"unit that produces a trailer",
			unit(func(u *sdk.UnitKind) { u.Produces = []record.Type{record.TypeTrailer} }),
			"not a data record",
		},
		{
			"duplicate unit", func(m *sdk.Metadata) { m.Units = append(m.Units, m.Units[0]) },
			"declared twice",
		},
		{
			"duplicate config field",
			func(m *sdk.Metadata) { m.Config = append(m.Config, m.Config[0]) }, "unique name",
		},
		{
			"attributes on a coverage line",
			func(m *sdk.Metadata) {
				m.Attributes[record.TypeCoverage] = map[string]sdk.AttrType{"x": sdk.AttrString}
			}, "not a data record",
		},
		{
			"no authentication method", func(m *sdk.Metadata) { m.SignIn.AuthMethods = nil },
			"at least one authentication method",
		},
		{
			"authentication method with a capital",
			func(m *sdk.Metadata) { m.SignIn.AuthMethods = []string{"Azure"} }, `method "Azure"`,
		},
		{
			"credential type with a hyphen",
			func(m *sdk.Metadata) { m.SignIn.CredentialType = "workload-identity" },
			`credential type "workload-identity"`,
		},
		{
			"audience for a URL rather than a host",
			func(m *sdk.Metadata) {
				m.SignIn.Audiences = map[string]string{"https://a.example": "https://a.example"}
			}, "needs a host or *.domain",
		},
		{
			"audience without a value",
			func(m *sdk.Metadata) { m.SignIn.Audiences = map[string]string{"*.a.example": ""} },
			"needs a host or *.domain",
		},
		{
			"read-only POST that is not a path suffix",
			func(m *sdk.Metadata) { m.ReadOnlyPosts = []string{"lookup"} }, `read-only POST "lookup"`,
		},
		{
			"read-only POST with a query",
			func(m *sdk.Metadata) { m.ReadOnlyPosts = []string{"/lookup?x=1"} }, "read-only POST",
		},
		{
			"read-only POST that matches every path",
			func(m *sdk.Metadata) { m.ReadOnlyPosts = []string{"/"} }, "read-only POST",
		},
		{
			"target without a service",
			func(m *sdk.Metadata) { m.ReadOnlyTargets = []string{"ListSecrets"} },
			"read-only target",
		},
		{
			"target with a space",
			func(m *sdk.Metadata) { m.ReadOnlyTargets = []string{"secretsmanager. List"} },
			"read-only target",
		},
		{
			"attribute of an unknown type",
			func(m *sdk.Metadata) { m.Attributes[record.TypeIdentity]["x"] = "object" },
			`unknown type "object"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := validMetadata()
			tt.change(&meta)
			err := meta.Validate()
			if err == nil {
				t.Fatal("Validate accepted invalid metadata")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestUnitKindInstance(t *testing.T) {
	got := sdk.UnitKind{ID: "applications", SubScope: "tenant"}.Instance()
	if got != "applications/tenant" {
		t.Errorf("Instance = %q, want applications/tenant", got)
	}
}

func fanoutMetadata() sdk.Metadata {
	meta := validMetadata()
	meta.Units = []sdk.UnitKind{
		{ID: "subscriptions", SubScope: "tenant", Produces: []record.Type{record.TypeIdentity}},
		{
			ID: "secrets", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions",
			Produces: []record.Type{record.TypeSecretEntry},
		},
	}
	return meta
}

func TestFanoutKindsNameADiscoveryUnit(t *testing.T) {
	if err := fanoutMetadata().Validate(); err != nil {
		t.Fatalf("Validate rejected valid fan-out metadata: %v", err)
	}
	for name, discoveredBy := range map[string]string{
		"no discovery unit":      "",
		"unknown discovery unit": "vaults",
		"discovered by itself":   "secrets",
	} {
		t.Run(name, func(t *testing.T) {
			meta := fanoutMetadata()
			meta.Units[1].DiscoveredBy = discoveredBy
			if err := meta.Validate(); err == nil || !strings.Contains(err.Error(), "discovery unit") {
				t.Errorf("Validate error = %v, want one about the discovery unit", err)
			}
		})
	}
}

func TestADiscoveryUnitMayProduceNothing(t *testing.T) {
	meta := fanoutMetadata()
	meta.Units[0].Produces = nil
	if err := meta.Validate(); err != nil {
		t.Errorf("Validate rejected a discovery unit that produces nothing: %v", err)
	}
	meta.Units[1].Fanout, meta.Units[1].DiscoveredBy = false, ""
	if err := meta.Validate(); err == nil {
		t.Error("Validate accepted a unit that produces nothing and discovers nothing")
	}
}

// Only a fan-out instance can leave its discovery unit's listing.
func TestOnlyAFanoutUnitIsAbsentWhenUnlisted(t *testing.T) {
	meta := fanoutMetadata()
	meta.Units[1].AbsentWhenUnlisted = true
	if err := meta.Validate(); err != nil {
		t.Errorf("Validate rejected a fan-out unit that is absent when unlisted: %v", err)
	}
	meta.Units[0].AbsentWhenUnlisted = true
	if err := meta.Validate(); err == nil || !strings.Contains(err.Error(), "absent when unlisted") {
		t.Errorf("Validate error = %v, want one about a unit that is not fan-out", err)
	}
}

func TestFanoutInstances(t *testing.T) {
	secrets := fanoutMetadata().Units[1]
	if got := secrets.Instance(); got != "secrets/*" {
		t.Errorf("Instance() = %q, want secrets/*", got)
	}
	if got := secrets.InstanceOf("0F1E2D3C-AAAA-BBBB-CCCC-000000000001"); got !=
		"secrets/0f1e2d3c-aaaa-bbbb-cccc-000000000001" {
		t.Errorf("InstanceOf = %q, want the lower-cased ID", got)
	}
}

func TestUnitKindOf(t *testing.T) {
	secrets := sdk.UnitKind{
		ID: "secrets", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions",
	}
	subscriptions := sdk.UnitKind{ID: "subscriptions", SubScope: "tenant"}
	meta := sdk.Metadata{Units: []sdk.UnitKind{subscriptions, secrets}}
	tests := []struct {
		unit record.Unit
		want string
		ok   bool
	}{
		{"subscriptions/tenant", "subscriptions", true},
		{"secrets/sub-a", "secrets", true},
		{"secrets/*", "", false},
		{"subscriptions/other", "", false},
		{"keys/sub-a", "", false},
	}
	for _, tt := range tests {
		kind, ok := meta.UnitKindOf(tt.unit)
		if ok != tt.ok || kind.ID != tt.want {
			t.Errorf("UnitKindOf(%s) = %q, %v; want %q, %v", tt.unit, kind.ID, ok, tt.want, tt.ok)
		}
	}
	if found, ok := meta.DiscoveryOf(secrets); !ok || found.ID != "subscriptions" {
		t.Errorf("DiscoveryOf(secrets) = %q, %v; want subscriptions", found.ID, ok)
	}
	if _, ok := meta.DiscoveryOf(subscriptions); ok {
		t.Error("DiscoveryOf found a discovery unit for a kind that has none")
	}
}

func TestUnitsDeclareTheirRelationshipTypes(t *testing.T) {
	relationships := []record.Type{record.TypeRelationship}
	tests := map[string]struct {
		unit sdk.UnitKind
		want string
	}{
		"undeclared": {
			sdk.UnitKind{ID: "grants", SubScope: "tenant", Produces: relationships},
			"declares no relationship types",
		},
		"declared without relationships": {
			sdk.UnitKind{
				ID: "apps", SubScope: "tenant", Produces: []record.Type{record.TypeIdentity},
				Relationships: []record.Rel{record.RelOwnedBy},
			},
			"produces no relationships",
		},
		"unknown type": {
			sdk.UnitKind{
				ID: "grants", SubScope: "tenant", Produces: relationships,
				Relationships: []record.Rel{"likes"},
			},
			`"likes", which does not exist`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			meta := validMetadata()
			meta.Units = []sdk.UnitKind{tt.unit}
			err := meta.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate = %v, want it to contain %s", err, tt.want)
			}
		})
	}
	declared := sdk.UnitKind{
		ID: "grants", SubScope: "tenant", Produces: relationships,
		Relationships: []record.Rel{record.RelHasPermission},
	}
	if !declared.Emits(record.RelHasPermission) || declared.Emits(record.RelOwnedBy) {
		t.Error("Emits does not follow the declaration")
	}
}
